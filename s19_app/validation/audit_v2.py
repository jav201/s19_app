"""Standalone Audit v2 engine for s19_app — 5-domain gates, untruncated accounting,
actionable root-cause clustering, A2L semantic checks, and live S19/HEX forensics.

Pure Python standard-library + ``s19_app.validation.model`` module:
- ZERO ``folio_a2l`` imports (standalone architectural boundary).
- ZERO ``textual``, ``rich``, or ``logging`` imports (compatible with R-RPT-HUB.7).
- Strict RFC 8259 JSON serialization (no NaN / Infinity).
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import math
import struct
from typing import Any, Optional

from ..range_index import address_in_sorted_ranges, build_sorted_range_index, range_in_sorted_ranges
from .model import ValidationIssue, ValidationSeverity
from .rule_catalog import build_rule_coverage, resolve_rule, rule_catalog_dicts

AUDIT_SCHEMA_VERSION: str = "2.0"

AUDIT_DOMAIN_ORDER: tuple[str, ...] = (
    "FIRMWARE",
    "A2L_STRUCTURE",
    "A2L_OVERLAPS",
    "CROSS_FORENSICS",
    "CAL_SANITY",
)

TRUNCATION_SENTINEL_CODES: frozenset[str] = frozenset(
    {
        "AUDIT_TRUNCATED",
        "OVERLAP_PAIR_CAP_HIT",
        "A2L_OVERLAP_CAP_HIT",
    }
)

_DATATYPE_INFO: dict[str, tuple[int, Optional[float], Optional[float], str]] = {
    # datatype: (byte_width, min_raw, max_raw, struct_code)
    "UBYTE": (1, 0.0, 255.0, "B"),
    "SBYTE": (1, -128.0, 127.0, "b"),
    "UWORD": (2, 0.0, 65535.0, "H"),
    "SWORD": (2, -32768.0, 32767.0, "h"),
    "ULONG": (4, 0.0, 4294967295.0, "I"),
    "SLONG": (4, -2147483648.0, 2147483647.0, "i"),
    "A_UINT64": (8, 0.0, float((1 << 64) - 1), "Q"),
    "A_INT64": (8, float(-(1 << 63)), float((1 << 63) - 1), "q"),
    "FLOAT32_IEEE": (4, -3.4028234663852886e38, 3.4028234663852886e38, "f"),
    "FLOAT64_IEEE": (8, None, None, "d"),
}

_CHAR_TYPE_REQUIRED_AXES: dict[str, int] = {
    "CURVE": 1,
    "MAP": 2,
    "CUBOID": 3,
    "CUBE_4": 4,
    "CUBE_5": 5,
}

_ALIGNMENT_FIELD_BY_WIDTH: dict[int, str] = {
    1: "ALIGNMENT_BYTE",
    2: "ALIGNMENT_WORD",
    4: "ALIGNMENT_LONG",
    8: "ALIGNMENT_INT64",
}

_CODE_DOMAIN_MAP: dict[str, str] = {
    # A2L Overlaps
    "A2L_OVERLAP_CONFLICT": "A2L_OVERLAPS",
    "A2L_OVERLAP_CAL_EXACT": "A2L_OVERLAPS",
    "A2L_OVERLAP_PARTIAL_MEAS": "A2L_OVERLAPS",
    "A2L_OVERLAP_ALIAS": "A2L_OVERLAPS",
    "A2L_SUBVIEW": "A2L_OVERLAPS",
    "A2L_SEGMENT_OVERLAP": "A2L_OVERLAPS",
    # Cross Forensics (A2L x S19/HEX x MAC)
    "CROSS_A2L_S19_OUT_OF_RANGE": "CROSS_FORENSICS",
    "CROSS_A2L_S19_OVERLAP_AMBIGUOUS": "CROSS_FORENSICS",
    "CROSS_MAC_S19_OUT_OF_RANGE": "CROSS_FORENSICS",
    "CROSS_MAC_S19_OVERLAP_AMBIGUOUS": "CROSS_FORENSICS",
    "CROSS_MAC_ONLY_SYMBOL": "CROSS_FORENSICS",
    "CROSS_A2L_ONLY_SYMBOL": "CROSS_FORENSICS",
    "TRIPLE_NAME_ADDRESS_MISMATCH": "CROSS_FORENSICS",
    "CROSS_S19_PARTIAL_OUT_OF_RANGE": "CROSS_FORENSICS",
    "CROSS_S19_AXIS_COUNT_MISMATCH": "CROSS_FORENSICS",
    # Calibration Sanity (live values, enums, axes, NaN/Inf, erased flash)
    "CROSS_S19_ALL_FF_ERASED": "CAL_SANITY",
    "CROSS_S19_FLOAT_NAN_INF": "CAL_SANITY",
    "CROSS_S19_INVALID_ENUM": "CAL_SANITY",
    "CROSS_S19_VALUE_OUT_OF_LIMITS": "CAL_SANITY",
    "CROSS_S19_AXIS_NOT_MONOTONIC": "CAL_SANITY",
    "A2L_INVERTED_LIMITS": "CAL_SANITY",
    "A2L_LIMIT_EXCEEDS_DATATYPE": "CAL_SANITY",
    "A2L_RAT_FUNC_ZERO_DENOM": "CAL_SANITY",
}

_RECOMMENDED_ACTIONS: dict[str, str] = {
    "A2L_OVERLAP_CONFLICT": "Inspect RECORD_LAYOUT element width, inline NO_AXIS_PTS headers, and linker map addresses; fix oversized A2L declaration or relocate conflicting symbol.",
    "A2L_FIX_AXIS_WITH_NO_AXIS_PTS": "Remove NO_AXIS_PTS_* from the RECORD_LAYOUT (or switch axis to STD_AXIS/COM_AXIS) so declared span matches ECU flash layout.",
    "A2L_AXIS_COUNT_MISMATCH": "Add or remove AXIS_DESCR blocks to match the CHARACTERISTIC type dimensionality (CURVE=1, MAP=2, CUBOID=3).",
    "A2L_RAT_FUNC_ZERO_DENOM": "Fix COMPU_METHOD RAT_FUNC COEFFS denominator (d, e, f) so denominator never evaluates to 0 over the valid domain.",
    "A2L_LIMIT_EXCEEDS_DATATYPE": "Align lower/upper limits with the physical range representable by the symbol datatype and COMPU_METHOD.",
    "A2L_UNALIGNED_ADDRESS": "Verify ECU_ADDRESS alignment against the target MCU's natural datatype alignment or declare explicit MOD_COMMON ALIGNMENT_*.",
    "A2L_SEGMENT_OVERFLOW": "Shrink the oversized symbol layout or expand the enclosing MEMORY_SEGMENT size in MOD_PAR.",
    "A2L_UNMAPPED_ADDR": "Declare the missing MEMORY_SEGMENT in MOD_PAR or verify the symbol ECU_ADDRESS.",
    "CROSS_S19_PARTIAL_OUT_OF_RANGE": "Symbol starts inside the firmware image but its tail overflows; verify RECORD_LAYOUT size against the linker map and S19/HEX segments.",
    "CROSS_S19_AXIS_COUNT_MISMATCH": "Inspect live inline NO_AXIS_PTS header bytes in flash; value is zero, erased, or exceeds A2L max_axis_points.",
    "CROSS_S19_ALL_FF_ERASED": "Flash bytes for this calibration are 0xFF (unprogrammed/erased); verify build fill or calibration patch coverage.",
    "CROSS_S19_FLOAT_NAN_INF": "Flash bytes decode to IEEE-754 NaN or Infinity; check endianness, address, or corrupt flash data.",
    "CROSS_S19_INVALID_ENUM": "Raw flash integer does not match any COMPU_VTAB / COMPU_VTAB_RANGE entry; verify enum table or flashed calibration.",
    "CROSS_S19_VALUE_OUT_OF_LIMITS": "Live physical value in firmware lies outside declared A2L [lower_limit, upper_limit].",
    "CROSS_S19_AXIS_NOT_MONOTONIC": "Axis breakpoints in firmware are non-monotonic or contain duplicate consecutive points; ECU interpolation may misbehave.",
    "TRIPLE_NAME_ADDRESS_MISMATCH": "Reconcile A2L ECU_ADDRESS with MAC symbol table address from the same linker build.",
}

_SEVERITY_RANK: dict[str, int] = {
    "ERROR": 0,
    "WARNING": 1,
    "INFO": 2,
    "OK": 3,
    "NEUTRAL": 4,
}


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _safe_float(value: Any) -> Optional[float]:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        fval = float(value)
        return fval if math.isfinite(fval) else None
    try:
        fval = float(str(value).strip())
        return fval if math.isfinite(fval) else None
    except (TypeError, ValueError):
        return None


def _norm_sev(sev: Any) -> str:
    if isinstance(sev, ValidationSeverity):
        return sev.value.upper()
    s = str(sev or "INFO").strip().upper()
    return s if s in _SEVERITY_RANK else "INFO"


def _fmt_addr(addr: Optional[int]) -> str:
    if not _is_int(addr):
        return "—"
    return f"0x{int(addr):08X}"


def _parse_hex_addr(raw: Any) -> Optional[int]:
    if _is_int(raw):
        return int(raw)
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return None
        try:
            return int(s, 0)
        except ValueError:
            return None
    return None


def classify_issue_domain(issue: ValidationIssue) -> str:
    """Assign a ``ValidationIssue`` deterministically to one of the 5 Audit v2 domains."""
    code = str(issue.code or "").strip().upper()
    if code in _CODE_DOMAIN_MAP:
        return _CODE_DOMAIN_MAP[code]
    artifact = str(issue.artifact or "").strip().lower()
    if artifact in ("s19", "hex", "firmware", "srec", "ihex"):
        return "FIRMWARE"
    if code.startswith(("S19_", "HEX_", "FW_")):
        return "FIRMWARE"
    if "OVERLAP" in code and artifact == "a2l":
        return "A2L_OVERLAPS"
    if artifact == "cross" or code.startswith(("CROSS_", "TRIPLE_")):
        return "CROSS_FORENSICS"
    if artifact == "mac" or code.startswith("MAC_"):
        return "CROSS_FORENSICS"
    return "A2L_STRUCTURE"


@dataclass(frozen=True)
class ActionableCluster:
    """Grouped actionable finding cluster (spatial ``island`` or rule ``pattern``)."""

    cluster_id: str
    mode: str  # "island" | "pattern"
    domain: str
    severity: str  # "ERROR" | "WARNING" | "INFO"
    code: str
    root_cause_code: str
    title: str
    segment: str
    addr_start: Optional[int]
    addr_end: Optional[int]
    symbol_count: int
    symbols: tuple[str, ...]
    finding_count: int
    proof_tag: str = ""
    proof_summary: str = ""
    recommended_action: str = ""
    geometry: dict[str, Any] = field(default_factory=dict)
    sample_findings: tuple[dict[str, Any], ...] = ()
    rule_id: str = ""
    criticality: str = "P2"

    def to_dict(self) -> dict[str, Any]:
        resolved = resolve_rule(self.code, self.severity)
        return {
            "cluster_id": self.cluster_id,
            "mode": self.mode,
            "domain": self.domain,
            "severity": self.severity,
            "rule_id": self.rule_id or resolved.rule_id,
            "criticality": self.criticality or resolved.criticality,
            "code": self.code,
            "root_cause_code": self.root_cause_code,
            "title": self.title,
            "segment": self.segment,
            "addr_start": self.addr_start,
            "addr_end": self.addr_end,
            "addr_range": (
                f"{_fmt_addr(self.addr_start)}..{_fmt_addr(self.addr_end)}"
                if _is_int(self.addr_start) and _is_int(self.addr_end)
                else (_fmt_addr(self.addr_start) if _is_int(self.addr_start) else "(Global / Unaddressed)")
            ),
            "symbol_count": self.symbol_count,
            "symbols": list(self.symbols),
            "finding_count": self.finding_count,
            "proof_tag": self.proof_tag,
            "proof_summary": self.proof_summary,
            "recommended_action": self.recommended_action,
            "geometry": dict(self.geometry),
            "sample_findings": [dict(f) for f in self.sample_findings],
        }


@dataclass(frozen=True)
class DomainGate:
    """Verification verdict and exact counts for one of the 5 Audit v2 domains."""

    domain: str
    status: str  # "PASS" | "WARN" | "BLOCK"
    errors: int
    warnings: int
    infos: int
    truncated: int
    clusters: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "status": self.status,
            "errors": self.errors,
            "warnings": self.warnings,
            "infos": self.infos,
            "truncated": self.truncated,
            "clusters": self.clusters,
        }


@dataclass(frozen=True)
class AuditSummaryV2:
    """Top-level Audit v2 summary carrying exact untruncated counts, 5 gates, and clusters."""

    schema_version: str
    overall_verdict: str  # "PASS" | "WARN" | "BLOCK"
    gates: tuple[DomainGate, ...]
    raw_counts_by_severity: dict[str, int]
    raw_counts_by_code: dict[str, int]
    emitted_counts_by_severity: dict[str, int]
    emitted_counts_by_code: dict[str, int]
    truncated_by_severity: dict[str, int]
    truncated_by_code: dict[str, int]
    pair_cap_hit: bool
    island_clusters: tuple[ActionableCluster, ...]
    pattern_clusters: tuple[ActionableCluster, ...]
    segments_atlas: tuple[dict[str, Any], ...]
    firmware_provenance: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        cov = build_rule_coverage(self.raw_counts_by_code, self.truncated_by_code)
        return {
            "schema_version": self.schema_version,
            "overall_verdict": self.overall_verdict,
            "gates": [g.to_dict() for g in self.gates],
            "criticality_counts": cov["criticality_counts"],
            "rule_counts": cov["rule_counts"],
            "rule_coverage": {
                "total_rules": cov["total_rules"],
                "triggered_rules": cov["triggered_rules"],
                "passed_rules": cov["passed_rules"],
            },
            "raw_counts_by_severity": dict(self.raw_counts_by_severity),
            "raw_counts_by_code": dict(self.raw_counts_by_code),
            "emitted_counts_by_severity": dict(self.emitted_counts_by_severity),
            "emitted_counts_by_code": dict(self.emitted_counts_by_code),
            "truncated_by_severity": dict(self.truncated_by_severity),
            "truncated_by_code": dict(self.truncated_by_code),
            "pair_cap_hit": bool(self.pair_cap_hit),
            "island_clusters": [c.to_dict() for c in self.island_clusters],
            "pattern_clusters": [c.to_dict() for c in self.pattern_clusters],
            "segments_atlas": [dict(z) for z in self.segments_atlas],
            "firmware_provenance": dict(self.firmware_provenance),
            "rule_catalog": rule_catalog_dicts(),
        }


# ---------------------------------------------------------------------------
# Helpers for extracting layout/axis/compu metadata from s19_app A2L payloads
# ---------------------------------------------------------------------------


def _layout_components(layout: Any) -> dict[str, Any]:
    """Normalize a record-layout entry from ``a2l_data['record_layouts_by_name']``."""
    if not isinstance(layout, Mapping):
        return {}
    return dict(layout)


def _resolve_layout_datatype(layout: Any) -> str:
    """Resolve primary value datatype from either ``decode_type``/``datatype`` or ``layout_items``."""
    if not isinstance(layout, Mapping):
        return ""
    direct = str(layout.get("decode_type") or layout.get("datatype") or "").strip().upper()
    if direct:
        return direct
    items = layout.get("layout_items")
    if isinstance(items, Sequence) and not isinstance(items, (str, bytes)):
        for kw_pref in ("FNC_VALUES", "AXIS_PTS_X", "AXIS_PTS_Y"):
            for it in items:
                if not isinstance(it, Mapping):
                    continue
                if str(it.get("keyword") or "").strip().upper() == kw_pref:
                    dt = str(it.get("datatype") or "").strip().upper()
                    if dt:
                        return dt
    return ""


def _layout_has_no_axis_pts(layout: Mapping[str, Any]) -> tuple[bool, int, list[str]]:
    """Detect inline ``NO_AXIS_PTS_X/Y/Z/4/5`` components and total header bytes."""
    found: list[str] = []
    header_bytes = 0
    # s19_app tui/a2l.py stores parsed items in 'layout_items' (and synthetic callers may use 'components')
    layout_items = layout.get("layout_items")
    if isinstance(layout_items, Sequence) and not isinstance(layout_items, (str, bytes)):
        for item in layout_items:
            if not isinstance(item, Mapping):
                continue
            kw = str(item.get("keyword") or "").strip().upper()
            if kw.startswith("NO_AXIS_PTS"):
                found.append(kw)
                dt = str(item.get("datatype") or "").strip().upper()
                if dt in _DATATYPE_INFO:
                    header_bytes += _DATATYPE_INFO[dt][0]
    components = layout.get("components")
    if not found and isinstance(components, Sequence) and not isinstance(components, (str, bytes)):
        for comp in components:
            if not isinstance(comp, Mapping):
                continue
            cname = str(comp.get("component") or comp.get("name") or "").strip().upper()
            if cname.startswith("NO_AXIS_PTS"):
                found.append(cname)
                dt = str(comp.get("datatype") or "").strip().upper()
                sz = int(comp.get("size") or 0)
                if sz <= 0 and dt in _DATATYPE_INFO:
                    sz = _DATATYPE_INFO[dt][0]
                header_bytes += max(sz, 0)
    if not found:
        fields_map = layout.get("fields")
        if isinstance(fields_map, Mapping):
            for k, v in fields_map.items():
                ku = str(k).strip().upper()
                if ku.startswith("NO_AXIS_PTS"):
                    found.append(ku)
                    if isinstance(v, Mapping):
                        dt = str(v.get("datatype") or "").strip().upper()
                        sz = _DATATYPE_INFO[dt][0] if dt in _DATATYPE_INFO else 0
                    else:
                        dt = str(v or "").strip().upper()
                        sz = _DATATYPE_INFO[dt][0] if dt in _DATATYPE_INFO else 0
                    header_bytes += sz
    if not found:
        for axis_key in ("no_axis_pts_x", "no_axis_pts_y", "no_axis_pts_z", "no_axis_pts_4", "no_axis_pts_5"):
            val = layout.get(axis_key)
            if val:
                found.append(axis_key.upper())
                dt = str(val.get("datatype") if isinstance(val, Mapping) else val).strip().upper()
                if dt in _DATATYPE_INFO:
                    header_bytes += _DATATYPE_INFO[dt][0]
    return bool(found), header_bytes, found


def _extract_layout_no_axis_from_sections(sections: Sequence[Any]) -> dict[str, list[tuple[str, str]]]:
    """Scan ``RECORD_LAYOUT`` sections directly for ``NO_AXIS_PTS_*`` tokens as fallback."""
    out: dict[str, list[tuple[str, str]]] = {}

    def _walk(nodes: Sequence[Any]) -> None:
        for node in nodes:
            if not isinstance(node, Mapping):
                continue
            name = str(node.get("name") or "").strip().upper()
            if name == "IF_DATA":
                continue
            if name == "RECORD_LAYOUT":
                meta_toks = str(node.get("meta") or "").strip().split()
                rl_name = meta_toks[0] if meta_toks else ""
                if not rl_name:
                    for ln in node.get("lines") or ():
                        parts = str(ln or "").strip().split()
                        if parts:
                            rl_name = parts[0]
                            break
                found: list[tuple[str, str]] = []
                for ln in node.get("lines") or ():
                    toks = str(ln or "").strip().split()
                    if len(toks) >= 3 and toks[0].upper().startswith("NO_AXIS_PTS"):
                        found.append((toks[0].upper(), toks[2].upper()))
                if rl_name and found:
                    out[rl_name] = found
            _walk(node.get("children") or ())

    _walk(sections)
    return out


def _extract_char_axes_from_sections(sections: Sequence[Any]) -> dict[str, list[dict[str, Any]]]:
    """Extract ``AXIS_DESCR`` blocks per ``CHARACTERISTIC`` directly from parsed sections."""
    out: dict[str, list[dict[str, Any]]] = {}

    def _walk(nodes: Sequence[Any]) -> None:
        for node in nodes:
            if not isinstance(node, Mapping):
                continue
            sname = str(node.get("name") or "").strip().upper()
            if sname == "IF_DATA":
                continue
            if sname == "CHARACTERISTIC":
                meta_toks = str(node.get("meta") or "").strip().split()
                cname = meta_toks[0] if meta_toks else ""
                if not cname:
                    for ln in node.get("lines") or ():
                        parts = str(ln or "").strip().split()
                        if parts:
                            cname = parts[0]
                            break
                axes: list[dict[str, Any]] = []
                for child in node.get("children") or ():
                    if not isinstance(child, Mapping):
                        continue
                    if str(child.get("name") or "").strip().upper() != "AXIS_DESCR":
                        continue
                    raw_text = " ".join(
                        [str(child.get("meta") or ""), *(str(l or "") for l in (child.get("lines") or ()))]
                    )
                    toks = raw_text.strip().split()
                    if toks:
                        attr = toks[0].upper()
                        max_pts: Optional[int] = None
                        if len(toks) >= 4:
                            try:
                                max_pts = int(toks[3], 0)
                            except ValueError:
                                max_pts = None
                        axes.append({"attribute": attr, "max_axis_points": max_pts})
                if cname:
                    out[cname] = axes
            _walk(node.get("children") or ())

    _walk(sections)
    return out


def _read_bytes_from_map(
    mem_map: Mapping[int, int],
    start: int,
    length: int,
) -> Optional[bytes]:
    """Read ``length`` contiguous bytes from ``mem_map``, or ``None`` if any byte is missing."""
    if length <= 0:
        return b""
    buf = bytearray(length)
    for idx in range(length):
        val = mem_map.get(start + idx)
        if val is None:
            return None
        buf[idx] = val & 0xFF
    return bytes(buf)


def _decode_scalar_bytes(raw: bytes, datatype: str, endian: str) -> Optional[float | int]:
    info = _DATATYPE_INFO.get(datatype.upper())
    if info is None:
        return None
    width, _lo, _hi, fmt_code = info
    if len(raw) < width:
        return None
    prefix = ">" if str(endian or "little").strip().lower() in ("big", "msb_first", "motorola") else "<"
    try:
        return struct.unpack(prefix + fmt_code, raw[:width])[0]
    except struct.error:
        return None


def _eval_rat_func(coeffs: Sequence[float], raw_val: float) -> Optional[float]:
    """ASAM MCD-2 MC RAT_FUNC inverse: ``INT = (a*p^2 + b*p + c)/(d*p^2 + e*p + f)``.
    For standard linear RAT_FUNC (``a == d == 0``, ``e == 0``), ``p = (f*raw - c) / b``;
    when ``b == 0`` and ``f != 0``, evaluates directly as ``(a*x^2+b*x+c)/(d*x^2+e*x+f)``."""
    if len(coeffs) != 6:
        return None
    a, b, c, d, e, f = coeffs
    if a == 0.0 and d == 0.0 and e == 0.0:
        if b == 0.0:
            return None
        val = (f * raw_val - c) / b
        return val if math.isfinite(val) else None
    denom = d * raw_val * raw_val + e * raw_val + f
    if denom == 0.0:
        return None
    val = (a * raw_val * raw_val + b * raw_val + c) / denom
    return val if math.isfinite(val) else None


def _extract_rat_func_coeffs(method: Mapping[str, Any]) -> Optional[tuple[float, ...]]:
    raw = method.get("coeffs")
    if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)) and len(raw) == 6:
        parsed = [_safe_float(x) for x in raw]
        if all(x is not None for x in parsed):
            return tuple(float(x) for x in parsed)  # type: ignore[arg-type]
    return None


# ---------------------------------------------------------------------------
# A2L Semantic Verifiers (Inc 1 — s19_app standalone)
# ---------------------------------------------------------------------------


def run_a2l_semantic_checks(
    a2l_data: Optional[Mapping[str, Any]],
    a2l_tags: Sequence[Mapping[str, Any]],
    *,
    cap_per_code: int = 500,
    stats_out: Optional[dict[str, Any]] = None,
) -> list[ValidationIssue]:
    """Run ASAM MCD-2 MC semantic integrity checks over parsed A2L structures.

    Emits:
    - ``A2L_AXIS_COUNT_MISMATCH`` (ERROR)
    - ``A2L_FIX_AXIS_WITH_NO_AXIS_PTS`` (ERROR)
    - ``A2L_RAT_FUNC_ZERO_DENOM`` (ERROR)
    - ``A2L_LIMIT_EXCEEDS_DATATYPE`` (WARNING)
    - ``A2L_UNALIGNED_ADDRESS`` (WARNING)
    """
    if not isinstance(a2l_data, Mapping):
        return []

    issues: list[ValidationIssue] = []
    emitted_by_code: Counter[str] = Counter()

    def _emit(
        code: str,
        severity: ValidationSeverity,
        message: str,
        *,
        symbol: Optional[str] = None,
        address: Optional[int] = None,
        line_number: Optional[int] = None,
        details: Optional[dict[str, str]] = None,
    ) -> None:
        if stats_out is not None:
            raw_sev = stats_out.setdefault("raw_counts_by_severity", {})
            sk = severity.value.upper()
            raw_sev[sk] = int(raw_sev.get(sk, 0)) + 1
            raw_code = stats_out.setdefault("raw_counts_by_code", {})
            raw_code[code] = int(raw_code.get(code, 0)) + 1
        if emitted_by_code[code] >= cap_per_code:
            return
        emitted_by_code[code] += 1
        issues.append(
            ValidationIssue(
                code=code,
                severity=severity,
                message=message,
                artifact="a2l",
                symbol=symbol,
                address=address,
                line_number=line_number,
                details=details or {},
            )
        )

    sections = a2l_data.get("sections") or ()
    record_layouts = a2l_data.get("record_layouts_by_name") or {}
    compu_methods = a2l_data.get("compu_methods_by_name") or {}
    mod_alignments = a2l_data.get("mod_common_alignments") or {}

    section_rl_no_axis = _extract_layout_no_axis_from_sections(sections) if sections else {}
    section_char_axes = _extract_char_axes_from_sections(sections) if sections else {}

    # 1. RAT_FUNC zero denominator check across COMPU_METHOD definitions
    if isinstance(compu_methods, Mapping):
        for cm_name, method in sorted(compu_methods.items(), key=lambda kv: str(kv[0])):
            if not isinstance(method, Mapping):
                continue
            ctype = str(method.get("conversion_type") or method.get("type") or "").strip().upper()
            if ctype != "RAT_FUNC":
                continue
            coeffs = _extract_rat_func_coeffs(method)
            if coeffs is None:
                continue
            a, b, c, d, e, f = coeffs
            # Always zero denominator (d=e=f=0) or linear RAT_FUNC with b=0 & a=0 & f!=0
            is_zero_denom = (d == 0.0 and e == 0.0 and f == 0.0) or (
                a == 0.0 and d == 0.0 and e == 0.0 and b == 0.0
            )
            if is_zero_denom:
                _emit(
                    "A2L_RAT_FUNC_ZERO_DENOM",
                    ValidationSeverity.ERROR,
                    (
                        f"COMPU_METHOD '{cm_name}' RAT_FUNC has zero denominator "
                        f"COEFFS ({a:g}, {b:g}, {c:g}, {d:g}, {e:g}, {f:g})."
                    ),
                    symbol=str(cm_name),
                    details={"compu_method": str(cm_name)},
                )

    # 2. Per-symbol semantic checks
    for tag in a2l_tags:
        if not isinstance(tag, Mapping):
            continue
        name = str(tag.get("name") or "").strip()
        if not name:
            continue
        section = str(tag.get("section") or "").strip().upper()
        addr = tag.get("effective_address")
        if not _is_int(addr):
            addr = tag.get("address")
        addr_int = int(addr) if _is_int(addr) else None
        line_no = int(tag["start_line"]) if _is_int(tag.get("start_line")) else None
        layout_name = str(tag.get("record_layout_name") or tag.get("deposit") or "").strip()
        layout = record_layouts.get(layout_name) if isinstance(record_layouts, Mapping) else None

        # 2a. CHARACTERISTIC axis count & FIX_AXIS + NO_AXIS_PTS mismatch
        if section == "CHARACTERISTIC":
            char_type = str(
                tag.get("char_type")
                or tag.get("characteristic_type")
                or tag.get("type")
                or tag.get("kind")
                or ""
            ).strip().upper()
            axes = tag.get("axes")
            if not isinstance(axes, Sequence) or isinstance(axes, (str, bytes)):
                axes = tag.get("axis_meta")
            if not isinstance(axes, Sequence) or isinstance(axes, (str, bytes)):
                axes = section_char_axes.get(name, ())
            else:
                axes = list(axes)

            if char_type in _CHAR_TYPE_REQUIRED_AXES:
                expected_axes = _CHAR_TYPE_REQUIRED_AXES[char_type]
                if sections or tag.get("axes") is not None or tag.get("axis_meta") is not None:
                    actual_axes = len(axes)
                    if actual_axes != expected_axes:
                        _emit(
                            "A2L_AXIS_COUNT_MISMATCH",
                            ValidationSeverity.ERROR,
                            (
                                f"CHARACTERISTIC '{name}' ({char_type}) declares "
                                f"{actual_axes} AXIS_DESCR block(s), expected {expected_axes}."
                            ),
                            symbol=name,
                            address=addr_int,
                            line_number=line_no,
                            details={
                                "characteristic_type": char_type,
                                "expected_axes": str(expected_axes),
                                "actual_axes": str(actual_axes),
                            },
                        )

            # FIX_AXIS paired with inline NO_AXIS_PTS_* in RECORD_LAYOUT
            has_fix_axis = any(
                isinstance(ax, Mapping)
                and str(ax.get("attribute") or ax.get("type") or ax.get("name") or "").strip().upper()
                == "FIX_AXIS"
                for ax in axes
            )
            if has_fix_axis and layout_name:
                has_no_pts, hdr_bytes, no_pts_fields = _layout_has_no_axis_pts(
                    _layout_components(layout)
                )
                if not has_no_pts and layout_name in section_rl_no_axis:
                    sec_fields = section_rl_no_axis[layout_name]
                    has_no_pts = True
                    no_pts_fields = [k for k, _ in sec_fields]
                    hdr_bytes = sum(
                        _DATATYPE_INFO[dt][0] for _, dt in sec_fields if dt in _DATATYPE_INFO
                    )
                if has_no_pts:
                    _emit(
                        "A2L_FIX_AXIS_WITH_NO_AXIS_PTS",
                        ValidationSeverity.ERROR,
                        (
                            f"CHARACTERISTIC '{name}' uses FIX_AXIS but RECORD_LAYOUT "
                            f"'{layout_name}' declares inline {', '.join(no_pts_fields)} "
                            f"({hdr_bytes} B header mismatch risk)."
                        ),
                        symbol=name,
                        address=addr_int,
                        line_number=line_no,
                        details={
                            "record_layout": layout_name,
                            "header_bytes": str(hdr_bytes),
                            "no_axis_fields": ",".join(no_pts_fields),
                        },
                    )

        # 2b. Limits vs datatype representable range (identity/NO_COMPU_METHOD or linear RAT_FUNC)
        datatype = str(tag.get("datatype") or tag.get("decode_type") or "").strip().upper()
        if not datatype and isinstance(layout, Mapping):
            datatype = _resolve_layout_datatype(layout)
        dt_info = _DATATYPE_INFO.get(datatype)

        low_lim = _safe_float(tag.get("lower_limit"))
        high_lim = _safe_float(tag.get("upper_limit"))
        if dt_info is not None and low_lim is not None and high_lim is not None and low_lim <= high_lim:
            _width, raw_min, raw_max, _fmt = dt_info
            if raw_min is not None and raw_max is not None:
                cm_name = str(tag.get("compu_method_name") or tag.get("conversion") or "").strip()
                phys_min: Optional[float] = None
                phys_max: Optional[float] = None
                if not cm_name or cm_name == "NO_COMPU_METHOD":
                    phys_min, phys_max = raw_min, raw_max
                elif isinstance(compu_methods, Mapping) and cm_name in compu_methods:
                    cm = compu_methods[cm_name]
                    if isinstance(cm, Mapping):
                        ctype = str(cm.get("conversion_type") or cm.get("type") or "").strip().upper()
                        if ctype == "IDENTICAL":
                            phys_min, phys_max = raw_min, raw_max
                        elif ctype == "RAT_FUNC":
                            coeffs = _extract_rat_func_coeffs(cm)
                            if coeffs and coeffs[0] == 0.0 and coeffs[3] == 0.0 and coeffs[4] == 0.0 and coeffs[1] != 0.0:
                                p0 = _eval_rat_func(coeffs, raw_min)
                                p1 = _eval_rat_func(coeffs, raw_max)
                                if p0 is not None and p1 is not None:
                                    phys_min, phys_max = min(p0, p1), max(p0, p1)
                if phys_min is not None and phys_max is not None:
                    tol = max(1e-6, abs(phys_max - phys_min) * 1e-6)
                    if low_lim < phys_min - tol or high_lim > phys_max + tol:
                        _emit(
                            "A2L_LIMIT_EXCEEDS_DATATYPE",
                            ValidationSeverity.WARNING,
                            (
                                f"Symbol '{name}' limits [{low_lim:g}, {high_lim:g}] exceed "
                                f"representable {datatype} range [{phys_min:g}, {phys_max:g}]."
                            ),
                            symbol=name,
                            address=addr_int,
                            line_number=line_no,
                            details={
                                "datatype": datatype,
                                "lower_limit": str(low_lim),
                                "upper_limit": str(high_lim),
                                "type_min": f"{phys_min:g}",
                                "type_max": f"{phys_max:g}",
                            },
                        )

        # 2c. Natural datatype alignment check
        if (
            dt_info is not None
            and addr_int is not None
            and addr_int > 0
            and tag.get("virtual") is not True
        ):
            width = dt_info[0]
            if width >= 2:
                # Respect explicit MOD_COMMON ALIGNMENT_* override if smaller than natural width
                req_align = width
                align_key = _ALIGNMENT_FIELD_BY_WIDTH.get(width)
                if isinstance(mod_alignments, Mapping) and align_key:
                    ov = mod_alignments.get(align_key) or mod_alignments.get(align_key.lower())
                    if _is_int(ov) and int(ov) >= 1:
                        req_align = min(width, int(ov))
                if req_align >= 2 and (addr_int % req_align) != 0:
                    _emit(
                        "A2L_UNALIGNED_ADDRESS",
                        ValidationSeverity.WARNING,
                        (
                            f"Symbol '{name}' ({datatype}) at {_fmt_addr(addr_int)} is not "
                            f"{req_align}-byte aligned."
                        ),
                        symbol=name,
                        address=addr_int,
                        line_number=line_no,
                        details={
                            "datatype": datatype,
                            "required_alignment": str(req_align),
                            "misalignment": str(addr_int % req_align),
                        },
                    )

    return issues


# ---------------------------------------------------------------------------
# A2L x S19/HEX Content-Aware Verifiers (Inc 1 — s19_app standalone)
# ---------------------------------------------------------------------------


def _resolve_sym_span(tag: Mapping[str, Any]) -> Optional[int]:
    for key in ("asam_length", "byte_size", "length"):
        val = tag.get(key)
        if _is_int(val) and int(val) >= 1:
            return int(val)
    return None


def _is_flash_candidate(tag: Mapping[str, Any]) -> bool:
    if tag.get("virtual") is True:
        return False
    region = str(tag.get("memory_region") or "").strip().lower()
    if region == "ram":
        return False
    sec = str(tag.get("section") or "").strip().upper()
    if sec == "MEASUREMENT" and region != "flash":
        return False
    return True


def run_cross_firmware_forensics(
    a2l_data: Optional[Mapping[str, Any]],
    a2l_tags: Sequence[Mapping[str, Any]],
    s19_ranges: Sequence[tuple[int, int]],
    firmware_mem_map: Optional[Mapping[int, int]],
    *,
    cap_per_code: int = 500,
    stats_out: Optional[dict[str, Any]] = None,
) -> list[ValidationIssue]:
    """Run A2L x S19/HEX content-aware integrity verifiers over live firmware bytes.

    Emits:
    - ``CROSS_S19_PARTIAL_OUT_OF_RANGE`` (ERROR)
    - ``CROSS_S19_AXIS_COUNT_MISMATCH`` (ERROR)
    - ``CROSS_S19_ALL_FF_ERASED`` (WARNING)
    - ``CROSS_S19_FLOAT_NAN_INF`` (ERROR)
    - ``CROSS_S19_INVALID_ENUM`` (WARNING)
    - ``CROSS_S19_VALUE_OUT_OF_LIMITS`` (WARNING)
    - ``CROSS_S19_AXIS_NOT_MONOTONIC`` (ERROR)
    """
    if firmware_mem_map is None or not a2l_tags:
        return []

    range_index = build_sorted_range_index(list(s19_ranges))
    record_layouts = (a2l_data.get("record_layouts_by_name") or {}) if isinstance(a2l_data, Mapping) else {}
    compu_methods = (a2l_data.get("compu_methods_by_name") or {}) if isinstance(a2l_data, Mapping) else {}
    compu_tabs = (a2l_data.get("compu_tabs_by_name") or {}) if isinstance(a2l_data, Mapping) else {}
    sections = (a2l_data.get("sections") or ()) if isinstance(a2l_data, Mapping) else ()
    section_rl_no_axis = _extract_layout_no_axis_from_sections(sections) if sections else {}
    section_char_axes = _extract_char_axes_from_sections(sections) if sections else {}

    issues: list[ValidationIssue] = []
    emitted_by_code: Counter[str] = Counter()

    def _emit(
        code: str,
        severity: ValidationSeverity,
        message: str,
        *,
        symbol: Optional[str] = None,
        address: Optional[int] = None,
        line_number: Optional[int] = None,
        details: Optional[dict[str, str]] = None,
    ) -> None:
        if stats_out is not None:
            raw_sev = stats_out.setdefault("raw_counts_by_severity", {})
            sk = severity.value.upper()
            raw_sev[sk] = int(raw_sev.get(sk, 0)) + 1
            raw_code = stats_out.setdefault("raw_counts_by_code", {})
            raw_code[code] = int(raw_code.get(code, 0)) + 1
        if emitted_by_code[code] >= cap_per_code:
            return
        emitted_by_code[code] += 1
        issues.append(
            ValidationIssue(
                code=code,
                severity=severity,
                message=message,
                artifact="cross",
                symbol=symbol,
                address=address,
                line_number=line_number,
                related_artifacts=["a2l", "s19"],
                details=details or {},
            )
        )

    all_symbols: list[Mapping[str, Any]] = list(a2l_tags)
    if isinstance(a2l_data, Mapping):
        seen_names = {str(t.get("name") or "").strip() for t in a2l_tags if isinstance(t, Mapping)}
        for ap in a2l_data.get("axis_pts") or ():
            if isinstance(ap, Mapping):
                ap_name = str(ap.get("name") or "").strip()
                if ap_name and ap_name not in seen_names:
                    all_symbols.append({"section": "AXIS_PTS", **ap})

    for tag in all_symbols:
        if not isinstance(tag, Mapping) or not _is_flash_candidate(tag):
            continue
        name = str(tag.get("name") or "").strip()
        if not name:
            continue
        addr = tag.get("effective_address")
        if not _is_int(addr):
            addr = tag.get("address")
        if not _is_int(addr) or int(addr) <= 0:
            continue
        addr_int = int(addr)
        span = _resolve_sym_span(tag)
        if span is None or span <= 0:
            continue
        line_no = int(tag["start_line"]) if _is_int(tag.get("start_line")) else None
        section = str(tag.get("section") or "").strip().upper()
        endian = str(tag.get("effective_byte_order") or tag.get("decode_endian") or "little")
        layout_name = str(tag.get("record_layout_name") or tag.get("deposit") or "").strip()
        layout = record_layouts.get(layout_name) if isinstance(record_layouts, Mapping) else None

        # 1. Partial out-of-range check (start present, full span missing)
        fully_covered = range_in_sorted_ranges(addr_int, span, range_index)
        if not fully_covered:
            start_present = address_in_sorted_ranges(addr_int, range_index) or (addr_int in firmware_mem_map)
            if start_present and span > 1:
                present_bytes = sum(1 for off in range(min(span, 65536)) if (addr_int + off) in firmware_mem_map)
                _emit(
                    "CROSS_S19_PARTIAL_OUT_OF_RANGE",
                    ValidationSeverity.ERROR,
                    (
                        f"Symbol '{name}' [{_fmt_addr(addr_int)}..{_fmt_addr(addr_int + span)}) "
                        f"({span} B) starts inside firmware image ({present_bytes} B present) "
                        f"but extends past mapped flash bytes."
                    ),
                    symbol=name,
                    address=addr_int,
                    line_number=line_no,
                    details={
                        "span_bytes": str(span),
                        "present_bytes": str(present_bytes),
                    },
                )
            continue

        # Read up to 64 KiB of symbol bytes for content forensics
        read_len = min(span, 65536)
        raw_bytes = _read_bytes_from_map(firmware_mem_map, addr_int, read_len)
        if raw_bytes is None:
            continue

        # 2. All-0xFF erased flash check for calibration blocks >= 2 bytes
        if section == "CHARACTERISTIC" and len(raw_bytes) >= 2 and all(b == 0xFF for b in raw_bytes):
            _emit(
                "CROSS_S19_ALL_FF_ERASED",
                ValidationSeverity.WARNING,
                (
                    f"CHARACTERISTIC '{name}' at {_fmt_addr(addr_int)} ({span} B) "
                    f"is 100% 0xFF (erased / unprogrammed flash)."
                ),
                symbol=name,
                address=addr_int,
                line_number=line_no,
                details={"span_bytes": str(span)},
            )

        # 3. Inline NO_AXIS_PTS header count check
        if section == "CHARACTERISTIC" and layout_name:
            no_axis_specs: list[tuple[str, str]] = []
            if isinstance(layout, Mapping):
                litems = layout.get("layout_items")
                if isinstance(litems, Sequence) and not isinstance(litems, (str, bytes)):
                    for item in litems:
                        if isinstance(item, Mapping):
                            kw = str(item.get("keyword") or "").upper()
                            if kw.startswith("NO_AXIS_PTS"):
                                no_axis_specs.append((kw, str(item.get("datatype") or "UWORD").upper()))
                comps = layout.get("components")
                if not no_axis_specs and isinstance(comps, Sequence) and not isinstance(comps, (str, bytes)):
                    for c in comps:
                        if isinstance(c, Mapping):
                            cn = str(c.get("component") or "").upper()
                            if cn.startswith("NO_AXIS_PTS"):
                                no_axis_specs.append((cn, str(c.get("datatype") or "UWORD").upper()))
            if not no_axis_specs and layout_name in section_rl_no_axis:
                no_axis_specs = list(section_rl_no_axis[layout_name])

            if no_axis_specs:
                axes_meta = tag.get("axes")
                if not isinstance(axes_meta, Sequence) or isinstance(axes_meta, (str, bytes)):
                    axes_meta = tag.get("axis_meta")
                if not isinstance(axes_meta, Sequence) or isinstance(axes_meta, (str, bytes)):
                    axes_meta = section_char_axes.get(name, ())
                hdr_off = 0
                for ax_idx, (field_name, dt_name) in enumerate(no_axis_specs):
                    dt_entry = _DATATYPE_INFO.get(dt_name)
                    if dt_entry is None or hdr_off + dt_entry[0] > len(raw_bytes):
                        break
                    val = _decode_scalar_bytes(raw_bytes[hdr_off : hdr_off + dt_entry[0]], dt_name, endian)
                    hdr_off += dt_entry[0]
                    if not isinstance(val, int):
                        continue
                    max_pts = None
                    if ax_idx < len(axes_meta) and isinstance(axes_meta[ax_idx], Mapping):
                        mp = axes_meta[ax_idx].get("max_axis_points") or axes_meta[ax_idx].get("max_pts")
                        mp_int = _parse_hex_addr(mp)
                        if mp_int is not None and mp_int > 0:
                            max_pts = mp_int
                    if val <= 0 or (max_pts is not None and val > max_pts):
                        _emit(
                            "CROSS_S19_AXIS_COUNT_MISMATCH",
                            ValidationSeverity.ERROR,
                            (
                                f"CHARACTERISTIC '{name}' live inline {field_name}={val} in flash "
                                f"at {_fmt_addr(addr_int)} is invalid"
                                + (f" (A2L max_axis_points={max_pts})." if max_pts is not None else ".")
                            ),
                            symbol=name,
                            address=addr_int,
                            line_number=line_no,
                            details={
                                "field": field_name,
                                "live_count": str(val),
                                "max_axis_points": str(max_pts) if max_pts is not None else "",
                            },
                        )

        # 4. Datatype decoding: Float NaN/Inf, Enum validity, Scalar value limits
        datatype = str(tag.get("datatype") or tag.get("decode_type") or "").strip().upper()
        if not datatype and isinstance(layout, Mapping):
            datatype = _resolve_layout_datatype(layout)
        dt_info = _DATATYPE_INFO.get(datatype)
        if dt_info is None:
            continue
        width = dt_info[0]
        elem_count = max(1, len(raw_bytes) // width) if width > 0 else 0

        # 4a. Float NaN / Inf across all elements (up to 4096 elements)
        if datatype in ("FLOAT32_IEEE", "FLOAT64_IEEE") and elem_count >= 1:
            bad_idx: Optional[int] = None
            bad_val_str = ""
            for idx in range(min(elem_count, 4096)):
                fval = _decode_scalar_bytes(raw_bytes[idx * width : (idx + 1) * width], datatype, endian)
                if isinstance(fval, float) and not math.isfinite(fval):
                    bad_idx = idx
                    bad_val_str = "NaN" if math.isnan(fval) else ("+Inf" if fval > 0 else "-Inf")
                    break
            if bad_idx is not None:
                _emit(
                    "CROSS_S19_FLOAT_NAN_INF",
                    ValidationSeverity.ERROR,
                    (
                        f"Symbol '{name}' ({datatype}) contains non-finite value {bad_val_str} "
                        f"at element [{bad_idx}] ({_fmt_addr(addr_int + bad_idx * width)})."
                    ),
                    symbol=name,
                    address=addr_int + bad_idx * width,
                    line_number=line_no,
                    details={"datatype": datatype, "element_index": str(bad_idx), "value": bad_val_str},
                )
                continue

        # 4b. Scalar VALUE checks (enum validity + physical limit check)
        char_type = str(
            tag.get("char_type")
            or tag.get("characteristic_type")
            or tag.get("type")
            or tag.get("kind")
            or ""
        ).strip().upper()
        is_scalar = (section == "CHARACTERISTIC" and char_type in ("", "VALUE") and elem_count == 1)
        if is_scalar:
            raw_val = _decode_scalar_bytes(raw_bytes[:width], datatype, endian)
            if raw_val is not None:
                cm_name = str(tag.get("compu_method_name") or tag.get("conversion") or "").strip()
                method = compu_methods.get(cm_name) if isinstance(compu_methods, Mapping) else None
                ctype = (
                    str(method.get("conversion_type") or method.get("type") or "").strip().upper()
                    if isinstance(method, Mapping)
                    else ""
                )
                # Enum check for TAB_VERB
                if ctype == "TAB_VERB" and isinstance(method, Mapping):
                    tab_ref = str(method.get("compu_tab_ref") or method.get("tab_ref") or "").strip()
                    tab = compu_tabs.get(tab_ref) if isinstance(compu_tabs, Mapping) else None
                    if isinstance(tab, Mapping) and not tab.get("default_value"):
                        valid_match = False
                        entries = tab.get("entries") or tab.get("pairs") or {}
                        if isinstance(entries, Mapping):
                            for ek in entries:
                                ef = _safe_float(ek)
                                if ef is not None and ef == float(raw_val):
                                    valid_match = True
                                    break
                        elif isinstance(entries, Sequence) and not isinstance(entries, (str, bytes)):
                            for item in entries:
                                if isinstance(item, Mapping):
                                    lo_e = _safe_float(item.get("min") if "min" in item else item.get("key"))
                                    hi_e = _safe_float(item.get("max") if "max" in item else item.get("key"))
                                    if lo_e is not None and hi_e is not None and lo_e <= float(raw_val) <= hi_e:
                                        valid_match = True
                                        break
                                elif isinstance(item, (tuple, list)) and len(item) >= 2:
                                    k0 = _safe_float(item[0])
                                    if len(item) >= 3:
                                        k1 = _safe_float(item[1])
                                        if k0 is not None and k1 is not None and k0 <= float(raw_val) <= k1:
                                            valid_match = True
                                            break
                                    elif k0 is not None and k0 == float(raw_val):
                                        valid_match = True
                                        break
                        if not valid_match and entries:
                            _emit(
                                "CROSS_S19_INVALID_ENUM",
                                ValidationSeverity.WARNING,
                                (
                                    f"CHARACTERISTIC '{name}' live raw value {raw_val} at "
                                    f"{_fmt_addr(addr_int)} is not defined in enum table '{tab_ref}'."
                                ),
                                symbol=name,
                                address=addr_int,
                                line_number=line_no,
                                details={"raw_value": str(raw_val), "compu_tab": tab_ref},
                            )

                # Physical limit check
                phys_val: Optional[float] = None
                if not cm_name or cm_name == "NO_COMPU_METHOD" or ctype == "IDENTICAL":
                    phys_val = float(raw_val)
                elif ctype == "RAT_FUNC" and isinstance(method, Mapping):
                    coeffs = _extract_rat_func_coeffs(method)
                    if coeffs is not None:
                        phys_val = _eval_rat_func(coeffs, float(raw_val))
                if phys_val is not None and math.isfinite(phys_val):
                    lo_lim = _safe_float(tag.get("lower_limit"))
                    hi_lim = _safe_float(tag.get("upper_limit"))
                    if lo_lim is not None and hi_lim is not None and lo_lim <= hi_lim:
                        if phys_val < lo_lim or phys_val > hi_lim:
                            _emit(
                                "CROSS_S19_VALUE_OUT_OF_LIMITS",
                                ValidationSeverity.WARNING,
                                (
                                    f"CHARACTERISTIC '{name}' live value {phys_val:g} at "
                                    f"{_fmt_addr(addr_int)} is outside A2L limits [{lo_lim:g}, {hi_lim:g}]."
                                ),
                                symbol=name,
                                address=addr_int,
                                line_number=line_no,
                                details={
                                    "physical_value": f"{phys_val:g}",
                                    "lower_limit": f"{lo_lim:g}",
                                    "upper_limit": f"{hi_lim:g}",
                                },
                            )

        # 5. Monotonicity check for AXIS_PTS
        if section == "AXIS_PTS" and elem_count >= 2:
            pts: list[float] = []
            for idx in range(min(elem_count, 4096)):
                v = _decode_scalar_bytes(raw_bytes[idx * width : (idx + 1) * width], datatype, endian)
                if v is None or (isinstance(v, float) and not math.isfinite(v)):
                    pts = []
                    break
                pts.append(float(v))
            if len(pts) >= 2:
                strictly_inc = all(pts[i] < pts[i + 1] for i in range(len(pts) - 1))
                strictly_dec = all(pts[i] > pts[i + 1] for i in range(len(pts) - 1))
                if not strictly_inc and not strictly_dec:
                    bad_pos = next(
                        (i for i in range(len(pts) - 1) if pts[i] >= pts[i + 1]),
                        0,
                    )
                    _emit(
                        "CROSS_S19_AXIS_NOT_MONOTONIC",
                        ValidationSeverity.ERROR,
                        (
                            f"AXIS_PTS '{name}' at {_fmt_addr(addr_int)} has non-monotonic "
                            f"breakpoints ({pts[bad_pos]:g} -> {pts[bad_pos + 1]:g} at index {bad_pos})."
                        ),
                        symbol=name,
                        address=addr_int,
                        line_number=line_no,
                        details={
                            "breakpoint_index": str(bad_pos),
                            "val_a": f"{pts[bad_pos]:g}",
                            "val_b": f"{pts[bad_pos + 1]:g}",
                        },
                    )

    return issues


# ---------------------------------------------------------------------------
# Live S19/HEX Overlap Forensics Prover (Causes 1, 2, 3)
# ---------------------------------------------------------------------------


def _prove_overlap_geometry(
    cluster_issues: Sequence[ValidationIssue],
    sym_by_name: Mapping[str, Mapping[str, Any]],
    record_layouts: Mapping[str, Any],
    section_rl_no_axis: Mapping[str, list[tuple[str, str]]],
    section_char_axes: Mapping[str, list[dict[str, Any]]],
    firmware_mem_map: Optional[Mapping[int, int]],
) -> tuple[str, str, dict[str, Any]]:
    """Inspect overlap geometry and optional live S19/HEX bytes to prove root cause."""
    conflict = next(
        (i for i in cluster_issues if i.code in ("A2L_OVERLAP_CONFLICT", "A2L_OVERLAP_CAL_EXACT")),
        None,
    )
    if conflict is None:
        return "", "", {}

    sym_a_name = str(conflict.symbol or "").strip()
    sym_b_name = str(conflict.details.get("peer_symbol") or "").strip()
    a_start = _parse_hex_addr(conflict.details.get("a_start"))
    a_end = _parse_hex_addr(conflict.details.get("a_end"))
    b_start = _parse_hex_addr(conflict.details.get("b_start"))
    b_end = _parse_hex_addr(conflict.details.get("b_end"))

    geom: dict[str, Any] = {}
    if a_start is not None and a_end is not None and b_start is not None and b_end is not None:
        a_span = max(0, a_end - a_start)
        b_span = max(0, b_end - b_start)
        gap_bytes = max(0, b_start - a_start)
        overlap_bytes = max(0, min(a_end, b_end) - max(a_start, b_start))
        geom = {
            "symbol_a": sym_a_name,
            "symbol_b": sym_b_name,
            "a_start": _fmt_addr(a_start),
            "a_end": _fmt_addr(a_end),
            "a_span_bytes": a_span,
            "b_start": _fmt_addr(b_start),
            "b_end": _fmt_addr(b_end),
            "b_span_bytes": b_span,
            "gap_bytes": gap_bytes,
            "overlap_bytes": overlap_bytes,
        }
    else:
        return "", "", geom

    tag_a = sym_by_name.get(sym_a_name) or {}
    layout_name = str(tag_a.get("record_layout_name") or tag_a.get("deposit") or "").strip()
    layout = record_layouts.get(layout_name) if isinstance(record_layouts, Mapping) else None
    endian = str(tag_a.get("effective_byte_order") or tag_a.get("decode_endian") or "little")
    axes_a = tag_a.get("axes")
    if not isinstance(axes_a, Sequence) or isinstance(axes_a, (str, bytes)):
        axes_a = tag_a.get("axis_meta")
    if not isinstance(axes_a, Sequence) or isinstance(axes_a, (str, bytes)):
        axes_a = section_char_axes.get(sym_a_name, ())

    has_no_pts, hdr_bytes, no_pts_fields = _layout_has_no_axis_pts(_layout_components(layout))
    sec_no_pts = section_rl_no_axis.get(layout_name, [])
    if not has_no_pts and sec_no_pts:
        has_no_pts = True
        no_pts_fields = [k for k, _ in sec_no_pts]
        hdr_bytes = sum(_DATATYPE_INFO[dt][0] for _, dt in sec_no_pts if dt in _DATATYPE_INFO)

    # Cause 2: FIX_AXIS paired with inline NO_AXIS_PTS_* header matching exact overshoot!
    has_fix_axis = any(
        isinstance(ax, Mapping)
        and str(ax.get("attribute") or ax.get("type") or ax.get("name") or "").strip().upper()
        == "FIX_AXIS"
        for ax in axes_a
    )
    if has_no_pts and hdr_bytes > 0 and overlap_bytes == hdr_bytes and has_fix_axis:
        hdr_hex = ""
        if firmware_mem_map is not None:
            raw_hdr = _read_bytes_from_map(firmware_mem_map, a_start, min(hdr_bytes, 16))
            if raw_hdr is not None:
                hdr_hex = raw_hdr.hex(" ").upper()
                geom["header_bytes_hex"] = hdr_hex
        proof_msg = (
            f"Declared span ({a_span} B) exceeds linker gap to '{sym_b_name}' ({gap_bytes} B) "
            f"by exactly {hdr_bytes} B — matching the phantom inline {', '.join(no_pts_fields)} "
            f"header on a FIX_AXIS table"
            + (f" (live flash bytes at {_fmt_addr(a_start)}: {hdr_hex})." if hdr_hex else ".")
        )
        return "PROVEN_NO_INLINE_HEADER", proof_msg, geom

    # Cause 3: Live inline NO_AXIS_PTS header proves smaller actual axis dimensions
    if has_no_pts and hdr_bytes > 0 and firmware_mem_map is not None and gap_bytes > hdr_bytes:
        specs = sec_no_pts
        if not specs and isinstance(layout, Mapping):
            comps = layout.get("components")
            if isinstance(comps, Sequence) and not isinstance(comps, (str, bytes)):
                specs = [
                    (str(c.get("component") or "").upper(), str(c.get("datatype") or "UWORD").upper())
                    for c in comps
                    if isinstance(c, Mapping) and str(c.get("component") or "").upper().startswith("NO_AXIS_PTS")
                ]
        if specs:
            raw_hdr = _read_bytes_from_map(firmware_mem_map, a_start, hdr_bytes)
            dt_a = str(tag_a.get("datatype") or tag_a.get("decode_type") or "").strip().upper()
            if not dt_a and isinstance(layout, Mapping):
                dt_a = _resolve_layout_datatype(layout)
            elem_w = _DATATYPE_INFO[dt_a][0] if dt_a in _DATATYPE_INFO else 0
            if raw_hdr is not None and elem_w > 0:
                dims: list[int] = []
                off = 0
                for _fn, dt_name in specs:
                    w = _DATATYPE_INFO[dt_name][0] if dt_name in _DATATYPE_INFO else 0
                    if w <= 0 or off + w > len(raw_hdr):
                        break
                    val = _decode_scalar_bytes(raw_hdr[off : off + w], dt_name, endian)
                    off += w
                    if isinstance(val, int) and val > 0:
                        dims.append(val)
                if dims:
                    prod = 1
                    for d in dims:
                        prod *= d
                    est_live_size = hdr_bytes + prod * elem_w
                    if est_live_size <= gap_bytes:
                        w_tag = "2B" if hdr_bytes <= 4 else "4B"
                        geom["live_axis_dims"] = dims
                        geom["estimated_live_bytes"] = est_live_size
                        return (
                            f"PROVEN_AXIS_DIM_{w_tag}",
                            (
                                f"Live inline header at {_fmt_addr(a_start)} reads dims "
                                f"{' x '.join(str(d) for d in dims)} -> {est_live_size} B, "
                                f"fitting inside linker gap ({gap_bytes} B) vs A2L declared {a_span} B."
                            ),
                            geom,
                        )

    # Cause 1: Over-declared datatype width (e.g. UWORD/ULONG vs actual 1B/2B storage)
    dt_a = str(tag_a.get("datatype") or tag_a.get("decode_type") or "").strip().upper()
    if not dt_a and isinstance(layout, Mapping):
        dt_a = _resolve_layout_datatype(layout)
    if dt_a in _DATATYPE_INFO and gap_bytes > 0 and a_span > gap_bytes:
        decl_w = _DATATYPE_INFO[dt_a][0]
        if decl_w >= 2:
            for cand_w in (1, 2):
                if cand_w >= decl_w:
                    continue
                if (a_span * cand_w) == (gap_bytes * decl_w):
                    proof_tag = f"PROVEN_DATATYPE_{cand_w}B"
                    proof_msg = (
                        f"Declared span {a_span} B uses {dt_a} ({decl_w} B/elem), "
                        f"while linker gap to '{sym_b_name}' is exactly {gap_bytes} B = "
                        f"{gap_bytes // cand_w} elements x {cand_w} B (over-declared datatype width)."
                    )
                    geom["inferred_elem_bytes"] = cand_w
                    return proof_tag, proof_msg, geom

    return "", "", geom


# ---------------------------------------------------------------------------
# Audit v2 Summary Builder (Exact Counts + Clustering + 5-Domain Gates)
# ---------------------------------------------------------------------------


def build_audit_summary_v2(
    issues: Sequence[ValidationIssue],
    *,
    a2l_data: Optional[Mapping[str, Any]] = None,
    a2l_tags: Sequence[Mapping[str, Any]] = (),
    audit_stats: Optional[Mapping[str, Any]] = None,
    firmware_mem_map: Optional[Mapping[int, int]] = None,
    firmware_provenance: Optional[Mapping[str, Any]] = None,
) -> AuditSummaryV2:
    """Build an :class:`AuditSummaryV2` with exact untruncated counts, 5 domain gates,
    spatial memory atlas, and island + pattern root-cause clusters."""
    # 1. Compute emitted counts (excluding truncation sentinel codes)
    emitted_by_sev: dict[str, int] = {"ERROR": 0, "WARNING": 0, "INFO": 0}
    emitted_by_code: Counter[str] = Counter()
    code_sev: dict[str, str] = {}
    code_domain: dict[str, str] = {}

    non_sentinel_issues: list[ValidationIssue] = []
    for issue in issues:
        code = str(issue.code or "UNKNOWN").strip()
        if code in TRUNCATION_SENTINEL_CODES:
            continue
        non_sentinel_issues.append(issue)
        sev = _norm_sev(issue.severity)
        if sev in emitted_by_sev:
            emitted_by_sev[sev] += 1
        emitted_by_code[code] += 1
        prev_sev = code_sev.get(code)
        if prev_sev is None or _SEVERITY_RANK.get(sev, 9) < _SEVERITY_RANK.get(prev_sev, 9):
            code_sev[code] = sev
        code_domain[code] = classify_issue_domain(issue)

    # 2. Merge exact raw untruncated counts from audit_stats (always >= emitted)
    raw_by_code: dict[str, int] = dict(emitted_by_code)
    stats_raw_code = (audit_stats or {}).get("raw_counts_by_code") or {}
    if isinstance(stats_raw_code, Mapping):
        for code, cnt in stats_raw_code.items():
            if code in TRUNCATION_SENTINEL_CODES or not _is_int(cnt):
                continue
            raw_by_code[str(code)] = max(int(raw_by_code.get(str(code), 0)), int(cnt))

    # Derive raw_by_sev consistently from raw_by_code + stats_raw_sev floor
    raw_by_sev: dict[str, int] = {"ERROR": 0, "WARNING": 0, "INFO": 0}
    for code, raw_cnt in raw_by_code.items():
        sev = code_sev.get(code, "WARNING")
        if sev in raw_by_sev:
            raw_by_sev[sev] += raw_cnt
    stats_raw_sev = (audit_stats or {}).get("raw_counts_by_severity") or {}
    if isinstance(stats_raw_sev, Mapping):
        for sev_k in ("ERROR", "WARNING", "INFO"):
            sv = stats_raw_sev.get(sev_k)
            if _is_int(sv):
                raw_by_sev[sev_k] = max(raw_by_sev[sev_k], int(sv))
    for sev_k in ("ERROR", "WARNING", "INFO"):
        raw_by_sev[sev_k] = max(raw_by_sev[sev_k], emitted_by_sev[sev_k])

    truncated_by_code: dict[str, int] = {}
    for code, raw_cnt in sorted(raw_by_code.items()):
        delta = max(0, raw_cnt - int(emitted_by_code.get(code, 0)))
        if delta > 0:
            truncated_by_code[code] = delta

    truncated_by_sev: dict[str, int] = {
        sev_k: max(0, raw_by_sev[sev_k] - emitted_by_sev[sev_k])
        for sev_k in ("ERROR", "WARNING", "INFO")
    }
    pair_cap_hit = bool((audit_stats or {}).get("pair_cap_hit", False))

    # 3. Symbol & segment lookup for forensics and Spatial Atlas
    sym_by_name: dict[str, Mapping[str, Any]] = {}
    for tag in a2l_tags:
        if isinstance(tag, Mapping):
            nm = str(tag.get("name") or "").strip()
            if nm and nm not in sym_by_name:
                sym_by_name[nm] = tag
    record_layouts = (a2l_data.get("record_layouts_by_name") or {}) if isinstance(a2l_data, Mapping) else {}
    sections = (a2l_data.get("sections") or ()) if isinstance(a2l_data, Mapping) else ()
    section_rl_no_axis = _extract_layout_no_axis_from_sections(sections) if sections else {}
    section_char_axes = _extract_char_axes_from_sections(sections) if sections else {}

    raw_segments = (a2l_data.get("memory_segments") or ()) if isinstance(a2l_data, Mapping) else ()
    seg_meta: list[dict[str, Any]] = []
    for seg in raw_segments:
        if not isinstance(seg, Mapping):
            continue
        base = seg.get("base")
        size = seg.get("size")
        sname = str(seg.get("block_name") or seg.get("name") or "").strip()
        if sname and _is_int(base) and _is_int(size) and int(size) > 0:
            seg_meta.append(
                {
                    "name": sname,
                    "base": int(base),
                    "end": int(base) + int(size),
                    "size": int(size),
                    "memory_type": str(seg.get("memory_type") or seg.get("type") or ""),
                }
            )

    def _segment_for_issue(issue: ValidationIssue) -> str:
        seg = str(issue.details.get("segment") or "").strip()
        if seg:
            return seg
        if _is_int(issue.address):
            addr_i = int(issue.address)
            for s in seg_meta:
                if s["base"] <= addr_i < s["end"]:
                    return s["name"]
            return "(unmapped)"
        return "(Global / Unaddressed)"

    # 4. Build Island clusters (connected components of overlap peers & co-located/same-symbol findings)
    parent: dict[int, int] = {idx: idx for idx in range(len(non_sentinel_issues))}

    def _find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def _union(x: int, y: int) -> None:
        rx, ry = _find(x), _find(y)
        if rx != ry:
            if rx < ry:
                parent[ry] = rx
            else:
                parent[rx] = ry

    sym_owner: dict[tuple[str, str], int] = {}
    addr_owner: dict[tuple[str, int], int] = {}
    unaddr_owner: dict[tuple[str, str, str], int] = {}

    for idx, issue in enumerate(non_sentinel_issues):
        dom = classify_issue_domain(issue)
        seg = _segment_for_issue(issue)
        syms: list[str] = []
        if issue.symbol:
            syms.append(str(issue.symbol).strip())
        peer = str(issue.details.get("peer_symbol") or "").strip()
        if peer:
            syms.append(peer)

        if syms:
            for s in syms:
                key = (seg, s)
                if key in sym_owner:
                    _union(sym_owner[key], idx)
                else:
                    sym_owner[key] = idx
        elif _is_int(issue.address):
            akey = (seg, int(issue.address))
            if akey in addr_owner:
                _union(addr_owner[akey], idx)
            else:
                addr_owner[akey] = idx
        else:
            ukey = (dom, str(issue.code), seg)
            if ukey in unaddr_owner:
                _union(unaddr_owner[ukey], idx)
            else:
                unaddr_owner[ukey] = idx

    comp_groups: dict[int, list[ValidationIssue]] = defaultdict(list)
    for idx, issue in enumerate(non_sentinel_issues):
        comp_groups[_find(idx)].append(issue)

    raw_islands: list[ActionableCluster] = []
    for members in comp_groups.values():
        members_sorted = sorted(
            members,
            key=lambda i: (
                _SEVERITY_RANK.get(_norm_sev(i.severity), 9),
                i.address if _is_int(i.address) else -1,
                str(i.code),
                str(i.symbol or ""),
            ),
        )
        lead = members_sorted[0]
        worst_sev = _norm_sev(lead.severity)
        dom = classify_issue_domain(lead)
        seg = _segment_for_issue(lead)

        sym_set: list[str] = []
        seen_s: set[str] = set()
        min_a: Optional[int] = None
        max_a: Optional[int] = None
        for m in members_sorted:
            for cand in (m.symbol, m.details.get("peer_symbol")):
                if cand:
                    cs = str(cand).strip()
                    if cs and cs not in seen_s:
                        seen_s.add(cs)
                        sym_set.append(cs)
            for addr_cand in (
                m.address,
                _parse_hex_addr(m.details.get("a_start")),
                _parse_hex_addr(m.details.get("b_start")),
            ):
                if _is_int(addr_cand):
                    ai = int(addr_cand)
                    min_a = ai if min_a is None else min(min_a, ai)
                    max_a = ai if max_a is None else max(max_a, ai)
            for end_cand in (
                _parse_hex_addr(m.details.get("a_end")),
                _parse_hex_addr(m.details.get("b_end")),
            ):
                if _is_int(end_cand):
                    ei = int(end_cand)
                    max_a = ei if max_a is None else max(max_a, ei)

        proof_tag, proof_summary, geom = _prove_overlap_geometry(
            members_sorted,
            sym_by_name,
            record_layouts,
            section_rl_no_axis,
            section_char_axes,
            firmware_mem_map,
        )
        root_code = proof_tag or str(lead.code)
        if len(sym_set) >= 2:
            title = f"{lead.code}: {sym_set[0]} <-> {sym_set[1]}" + (
                f" (+{len(sym_set) - 2} more)" if len(sym_set) > 2 else ""
            )
        elif sym_set:
            title = f"{lead.code}: {sym_set[0]}"
        else:
            title = f"{lead.code} ({len(members_sorted)} finding(s))"

        samples = tuple(
            {
                "code": m.code,
                "severity": _norm_sev(m.severity),
                "artifact": m.artifact,
                "symbol": m.symbol or "",
                "address": _fmt_addr(m.address),
                "line_number": m.line_number,
                "message": m.message,
                "details": dict(m.details),
            }
            for m in members_sorted[:25]
        )

        lead_rule = resolve_rule(str(lead.code), worst_sev)
        raw_islands.append(
            ActionableCluster(
                cluster_id="",
                mode="island",
                domain=dom,
                severity=worst_sev,
                code=str(lead.code),
                root_cause_code=root_code,
                title=title,
                segment=seg,
                addr_start=min_a,
                addr_end=max_a,
                symbol_count=len(sym_set),
                symbols=tuple(sym_set[:20]),
                finding_count=len(members_sorted),
                proof_tag=proof_tag,
                proof_summary=proof_summary,
                recommended_action=_RECOMMENDED_ACTIONS.get(str(lead.code), lead_rule.action),
                geometry=geom,
                sample_findings=samples,
                rule_id=lead_rule.rule_id,
                criticality=lead_rule.criticality,
            )
        )

    raw_islands.sort(
        key=lambda c: (
            _SEVERITY_RANK.get(c.severity, 9),
            -c.finding_count,
            c.addr_start if _is_int(c.addr_start) else -1,
            c.code,
            c.title,
        )
    )
    island_clusters = tuple(
        ActionableCluster(
            cluster_id=f"C-{idx + 1:03d}",
            mode=c.mode,
            domain=c.domain,
            severity=c.severity,
            code=c.code,
            root_cause_code=c.root_cause_code,
            title=c.title,
            segment=c.segment,
            addr_start=c.addr_start,
            addr_end=c.addr_end,
            symbol_count=c.symbol_count,
            symbols=c.symbols,
            finding_count=c.finding_count,
            proof_tag=c.proof_tag,
            proof_summary=c.proof_summary,
            recommended_action=c.recommended_action,
            geometry=c.geometry,
            sample_findings=c.sample_findings,
            rule_id=c.rule_id,
            criticality=c.criticality,
        )
        for idx, c in enumerate(raw_islands)
    )

    # 5. Build Pattern clusters (grouped by (domain, code, segment))
    pat_groups: dict[tuple[str, str, str], list[ValidationIssue]] = defaultdict(list)
    for issue in non_sentinel_issues:
        pat_groups[(classify_issue_domain(issue), str(issue.code), _segment_for_issue(issue))].append(issue)

    raw_patterns: list[ActionableCluster] = []
    for (dom, code, seg), members in pat_groups.items():
        worst_sev = min((_norm_sev(m.severity) for m in members), key=lambda s: _SEVERITY_RANK.get(s, 9))
        sym_list: list[str] = []
        seen_p: set[str] = set()
        min_a = None
        max_a = None
        for m in members:
            if m.symbol:
                s = str(m.symbol).strip()
                if s and s not in seen_p:
                    seen_p.add(s)
                    sym_list.append(s)
            if _is_int(m.address):
                ai = int(m.address)
                min_a = ai if min_a is None else min(min_a, ai)
                max_a = ai if max_a is None else max(max_a, ai)
        # Include any truncated delta when this pattern covers the sole segment for that code
        total_for_code = raw_by_code.get(code, len(members))
        pattern_count = (
            total_for_code
            if sum(1 for (_, c2, _) in pat_groups if c2 == code) == 1
            else len(members)
        )
        samples = tuple(
            {
                "code": m.code,
                "severity": _norm_sev(m.severity),
                "artifact": m.artifact,
                "symbol": m.symbol or "",
                "address": _fmt_addr(m.address),
                "line_number": m.line_number,
                "message": m.message,
                "details": dict(m.details),
            }
            for m in members[:25]
        )
        pat_rule = resolve_rule(code, worst_sev)
        raw_patterns.append(
            ActionableCluster(
                cluster_id="",
                mode="pattern",
                domain=dom,
                severity=worst_sev,
                code=code,
                root_cause_code=code,
                title=f"{code} in {seg} ({pattern_count} occurrence(s))",
                segment=seg,
                addr_start=min_a,
                addr_end=max_a,
                symbol_count=len(sym_list),
                symbols=tuple(sym_list[:20]),
                finding_count=pattern_count,
                recommended_action=_RECOMMENDED_ACTIONS.get(code, pat_rule.action),
                sample_findings=samples,
                rule_id=pat_rule.rule_id,
                criticality=pat_rule.criticality,
            )
        )

    raw_patterns.sort(
        key=lambda c: (
            _SEVERITY_RANK.get(c.severity, 9),
            -c.finding_count,
            c.code,
            c.segment,
        )
    )
    pattern_clusters = tuple(
        ActionableCluster(
            cluster_id=f"P-{idx + 1:03d}",
            mode=c.mode,
            domain=c.domain,
            severity=c.severity,
            code=c.code,
            root_cause_code=c.root_cause_code,
            title=c.title,
            segment=c.segment,
            addr_start=c.addr_start,
            addr_end=c.addr_end,
            symbol_count=c.symbol_count,
            symbols=c.symbols,
            finding_count=c.finding_count,
            recommended_action=c.recommended_action,
            sample_findings=c.sample_findings,
            rule_id=c.rule_id,
            criticality=c.criticality,
        )
        for idx, c in enumerate(raw_patterns)
    )

    # 6. Build 5-Domain Verification Gates (using exact untruncated counts)
    dom_counts: dict[str, dict[str, int]] = {
        d: {"ERROR": 0, "WARNING": 0, "INFO": 0, "truncated": 0, "clusters": 0}
        for d in AUDIT_DOMAIN_ORDER
    }
    for code, raw_cnt in raw_by_code.items():
        dom = code_domain.get(code)
        if dom not in dom_counts:
            dom = classify_issue_domain(
                ValidationIssue(code=code, severity=ValidationSeverity.WARNING, message=code, artifact="a2l")
            )
        sev = code_sev.get(code, "WARNING")
        if sev in ("ERROR", "WARNING", "INFO"):
            dom_counts[dom][sev] += raw_cnt
        dom_counts[dom]["truncated"] += truncated_by_code.get(code, 0)
    for cl in island_clusters:
        if cl.domain in dom_counts:
            dom_counts[cl.domain]["clusters"] += 1

    gates: list[DomainGate] = []
    for dom in AUDIT_DOMAIN_ORDER:
        dc = dom_counts[dom]
        if dc["ERROR"] > 0:
            status = "BLOCK"
        elif dc["WARNING"] > 0 or dc["truncated"] > 0:
            status = "WARN"
        else:
            status = "PASS"
        gates.append(
            DomainGate(
                domain=dom,
                status=status,
                errors=dc["ERROR"],
                warnings=dc["WARNING"],
                infos=dc["INFO"],
                truncated=dc["truncated"],
                clusters=dc["clusters"],
            )
        )

    if any(g.status == "BLOCK" for g in gates) or raw_by_sev["ERROR"] > 0:
        overall_verdict = "BLOCK"
    elif any(g.status == "WARN" for g in gates) or raw_by_sev["WARNING"] > 0 or pair_cap_hit:
        overall_verdict = "WARN"
    else:
        overall_verdict = "PASS"

    # 7. Build Spatial Memory Atlas zones (declared segments + (unmapped) + (Global / Unaddressed))
    zone_map: dict[str, dict[str, Any]] = {}
    for s in seg_meta:
        zone_map[s["name"]] = {
            "name": s["name"],
            "base": s["base"],
            "end": s["end"],
            "size": s["size"],
            "memory_type": s["memory_type"],
            "errors": 0,
            "warnings": 0,
            "infos": 0,
            "cluster_ids": [],
        }

    for cl in island_clusters:
        z = zone_map.get(cl.segment)
        if z is None:
            z = {
                "name": cl.segment,
                "base": cl.addr_start,
                "end": cl.addr_end,
                "size": (
                    max(1, cl.addr_end - cl.addr_start)
                    if _is_int(cl.addr_start) and _is_int(cl.addr_end)
                    else 0
                ),
                "memory_type": "VIRTUAL" if cl.segment.startswith("(") else "",
                "errors": 0,
                "warnings": 0,
                "infos": 0,
                "cluster_ids": [],
            }
            zone_map[cl.segment] = z
        z["cluster_ids"].append(cl.cluster_id)

    for issue in non_sentinel_issues:
        seg = _segment_for_issue(issue)
        if seg in zone_map:
            sev = _norm_sev(issue.severity)
            if sev == "ERROR":
                zone_map[seg]["errors"] += 1
            elif sev == "WARNING":
                zone_map[seg]["warnings"] += 1
            elif sev == "INFO":
                zone_map[seg]["infos"] += 1

    atlas_zones = tuple(
        sorted(
            zone_map.values(),
            key=lambda z: (
                1 if str(z["name"]).startswith("(") else 0,
                z["base"] if _is_int(z["base"]) else (1 << 65),
                str(z["name"]),
            ),
        )
    )

    return AuditSummaryV2(
        schema_version=AUDIT_SCHEMA_VERSION,
        overall_verdict=overall_verdict,
        gates=tuple(gates),
        raw_counts_by_severity=raw_by_sev,
        raw_counts_by_code=dict(sorted(raw_by_code.items())),
        emitted_counts_by_severity=emitted_by_sev,
        emitted_counts_by_code=dict(sorted(emitted_by_code.items())),
        truncated_by_severity=truncated_by_sev,
        truncated_by_code=truncated_by_code,
        pair_cap_hit=pair_cap_hit,
        island_clusters=island_clusters,
        pattern_clusters=pattern_clusters,
        segments_atlas=atlas_zones,
        firmware_provenance=dict(firmware_provenance or {}),
    )


__all__ = [
    "AUDIT_DOMAIN_ORDER",
    "AUDIT_SCHEMA_VERSION",
    "TRUNCATION_SENTINEL_CODES",
    "ActionableCluster",
    "AuditSummaryV2",
    "DomainGate",
    "build_audit_summary_v2",
    "classify_issue_domain",
    "run_a2l_semantic_checks",
    "run_cross_firmware_forensics",
]
