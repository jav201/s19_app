from __future__ import annotations

from bisect import bisect_left
from collections.abc import Iterable, Iterator, Mapping, Sequence
import heapq
from dataclasses import dataclass
from typing import Any, Optional

from ..range_index import (
    address_in_sorted_ranges,
    build_sorted_range_index,
    range_in_sorted_ranges,
)
from .audit_v2 import (
    AuditSummaryV2,
    build_audit_summary_v2,
    run_a2l_semantic_checks,
    run_cross_firmware_forensics,
)
from .model import CoverageMetrics, ValidationIssue, ValidationSeverity
from .rules import validate_a2l_structure, validate_mac_records


#: Names per C-level ``sorted`` call in ``_sorted_in_slices``.
SORT_SLICE = 4096

_FIRMWARE_SEVERITY_MAP: dict[str, ValidationSeverity] = {
    "ERROR": ValidationSeverity.ERROR,
    "WARNING": ValidationSeverity.WARNING,
    "INFO": ValidationSeverity.INFO,
}


def _sorted_in_slices(names: Iterable[Any]) -> Iterator[Any]:
    """Yield ``names`` in ``sorted()`` order without one long C-level sort.

    One ``sorted()`` over ~220 k names holds the GIL for ~0.15 s and starves
    the UI tick (R-A2L-REFRESH.050). Each slice of at most ``SORT_SLICE``
    names is sorted alone and the runs are merged; the items are distinct,
    so the merged order equals ``sorted(names)``.
    """
    items = list(names)
    runs = [sorted(items[i:i + SORT_SLICE]) for i in range(0, len(items), SORT_SLICE)]
    return heapq.merge(*runs)


# code-wire: _span_first_overlap
def _span_first_overlap(
    start: int,
    length: int,
    sorted_overlaps: list[int],
) -> Optional[int]:
    """Return the first overlapped byte address in ``[start, start + max(1, length))``
    in O(log M) via binary search, or ``None`` when no byte in the span overlaps."""
    if not sorted_overlaps:
        return None
    if isinstance(start, bool) or not isinstance(start, int):
        return None
    span = (
        length
        if isinstance(length, int) and not isinstance(length, bool) and length >= 1
        else 1
    )
    idx = bisect_left(sorted_overlaps, start)
    if idx < len(sorted_overlaps) and sorted_overlaps[idx] < start + span:
        return sorted_overlaps[idx]
    return None


# code-wire: firmware_findings_to_issues
def firmware_findings_to_issues(
    findings: Sequence[Mapping[str, Any]],
    artifact: str = "s19",
    *,
    cap_per_severity: int = 500,
    stats_out: Optional[dict[str, Any]] = None,
) -> list[ValidationIssue]:
    """Convert hardened ``S19File`` / ``IntelHexFile`` ``get_validation_findings()``
    entries into bounded severity-preserving ``ValidationIssue`` records."""
    if not findings:
        return []
    cap = (
        cap_per_severity
        if isinstance(cap_per_severity, int)
        and not isinstance(cap_per_severity, bool)
        and cap_per_severity >= 0
        else 500
    )
    artifact_label = str(artifact or "s19").strip() or "s19"
    counts: dict[ValidationSeverity, int] = {
        ValidationSeverity.ERROR: 0,
        ValidationSeverity.WARNING: 0,
        ValidationSeverity.INFO: 0,
    }
    issues: list[ValidationIssue] = []
    for entry in findings:
        if not isinstance(entry, Mapping):
            continue
        raw_sev = entry.get("severity")
        sev_key = (
            raw_sev.value.strip().upper()
            if isinstance(raw_sev, ValidationSeverity)
            else str(raw_sev or "").strip().upper()
        )
        severity = _FIRMWARE_SEVERITY_MAP.get(sev_key, ValidationSeverity.WARNING)
        code = (
            str(entry.get("code") or "").strip()
            or f"{artifact_label.upper()}_VALIDATION"
        )
        if stats_out is not None:
            raw_sev_map = stats_out.setdefault("raw_counts_by_severity", {})
            sk = severity.value.upper()
            raw_sev_map[sk] = int(raw_sev_map.get(sk, 0)) + 1
            raw_code_map = stats_out.setdefault("raw_counts_by_code", {})
            raw_code_map[code] = int(raw_code_map.get(code, 0)) + 1
        if counts.get(severity, 0) >= cap:
            continue
        raw_line = entry.get("line_number")
        line_number = (
            int(raw_line)
            if isinstance(raw_line, int) and not isinstance(raw_line, bool)
            else None
        )
        raw_addr = entry.get("address")
        address = (
            int(raw_addr)
            if isinstance(raw_addr, int) and not isinstance(raw_addr, bool)
            else None
        )
        message = str(entry.get("message") or code)
        raw_details = entry.get("details")
        details: dict[str, str] = {}
        if isinstance(raw_details, Mapping):
            details = {
                str(k): str(v) for k, v in raw_details.items() if v is not None
            }
        issues.append(
            ValidationIssue(
                code=code,
                severity=severity,
                message=message,
                artifact=artifact_label,
                address=address,
                line_number=line_number,
                details=details,
            )
        )
        counts[severity] = counts.get(severity, 0) + 1
    return issues


@dataclass(slots=True)
class ValidationReport:
    issues: list[ValidationIssue]
    coverage: CoverageMetrics
    audit_summary: Optional[AuditSummaryV2] = None


# code-wire: validate_artifact_consistency
def validate_artifact_consistency(
    mac_records: list[dict],
    a2l_tags: list[dict],
    a2l_data: Optional[dict],
    s19_ranges: list[tuple[int, int]],
    overlapped_addresses: Optional[set[int]] = None,
    alias_policy: str = "warn",
    *,
    identical_overlapped_addresses: Optional[set[int]] = None,
    firmware_findings: Optional[Sequence[Mapping[str, Any]]] = None,
    firmware_artifact: str = "s19",
    firmware_mem_map: Optional[Mapping[int, int]] = None,
    firmware_filename: str = "",
    include_semantic_checks: bool = True,
) -> ValidationReport:
    """
    Summary:
        Validate internal and cross-artifact consistency across S19/HEX, MAC, and A2L datasets.

    Args:
        mac_records (list[dict]): Parsed MAC records.
        a2l_tags (list[dict]): Parsed/enriched A2L tags.
        a2l_data (Optional[dict]): Parsed A2L document payload for structure/reference checks.
        s19_ranges (list[tuple[int, int]]): Loaded firmware contiguous ranges as ``(start, end)``.
        overlapped_addresses (Optional[set[int]]): Conflicting overlapped firmware byte addresses.
        alias_policy (str): Duplicate-MAC-address handling mode (``allow``, ``warn``, ``error``).
        identical_overlapped_addresses (Optional[set[int]]): Identical-byte overwrite addresses
            accepted without escalating into conflict overlap issues.
        firmware_findings (Optional[Sequence[Mapping[str, Any]]]): Optional hardened loader
            validation finding dicts to forward into the report.
        firmware_artifact (str): Primary firmware artifact label (``"s19"`` or ``"hex"``).

    Returns:
        ValidationReport: Combined issue list and coverage metrics.

    Data Flow:
        - Forward optional firmware loader findings into typed issues.
        - Run MAC and A2L internal validators.
        - Build name/address indexes and execute pairwise cross checks with
          Flash-vs-RAM filtering and full-span binary-search overlap detection.
        - Run triple-consistency checks for symbol name/address agreement.
        - Aggregate and return coverage metrics for dashboards and summaries.

    Dependencies:
        Uses:
        - ``firmware_findings_to_issues``
        - ``_span_first_overlap``
        - ``validate_mac_records``
        - ``validate_a2l_structure``
        Used by:
        - TUI cross-validation integration points
        - Validation engine tests
    """
    _ = identical_overlapped_addresses  # accepted explicitly; never escalates to conflict overlap
    max_addr_space = 1 << 64
    overlap_set: set[int] = (
        {
            int(a)
            for a in overlapped_addresses
            if isinstance(a, int)
            and not isinstance(a, bool)
            and 0 <= a < max_addr_space
        }
        if overlapped_addresses
        else set()
    )
    sorted_overlaps: list[int] = (
        list(_sorted_in_slices(overlap_set)) if overlap_set else []
    )
    range_index = build_sorted_range_index(s19_ranges)
    audit_stats: dict[str, Any] = {}
    issues: list[ValidationIssue] = []
    if firmware_findings:
        issues.extend(
            firmware_findings_to_issues(
                firmware_findings,
                artifact=firmware_artifact,
                stats_out=audit_stats,
            )
        )
    issues.extend(
        validate_mac_records(
            mac_records,
            alias_policy=alias_policy,
            a2l_tags=a2l_tags,
            overlapped_addresses=overlap_set,
        )
    )
    if a2l_data is not None:
        issues.extend(
            validate_a2l_structure(
                a2l_data,
                tags=a2l_tags,
                audit_stats_out=audit_stats,
            )
        )
        if include_semantic_checks:
            issues.extend(
                run_a2l_semantic_checks(
                    a2l_data,
                    a2l_tags,
                    stats_out=audit_stats,
                )
            )
    if firmware_mem_map is not None and a2l_tags:
        issues.extend(
            run_cross_firmware_forensics(
                a2l_data,
                a2l_tags,
                s19_ranges,
                firmware_mem_map,
                stats_out=audit_stats,
            )
        )

    metrics = CoverageMetrics()
    mac_by_name: dict[str, dict] = {}
    for record in mac_records:
        if not record.get("parse_ok"):
            continue
        name = str(record.get("name") or "").strip()
        addr = record.get("address")
        if not isinstance(addr, int) or isinstance(addr, bool):
            continue
        if name:
            mac_by_name[name.lower()] = record
        metrics.mac_total += 1
        if address_in_sorted_ranges(addr, range_index):
            metrics.mac_in_s19 += 1
        else:
            issues.append(
                ValidationIssue(
                    code="CROSS_MAC_S19_OUT_OF_RANGE",
                    severity=ValidationSeverity.WARNING,
                    message=f"MAC symbol '{name or '?'}' address 0x{addr:08X} not present in S19 image.",
                    artifact="cross",
                    symbol=name or None,
                    address=addr,
                    related_artifacts=["mac", "s19"],
                )
            )
        if addr in overlap_set:
            issues.append(
                ValidationIssue(
                    code="CROSS_MAC_S19_OVERLAP_AMBIGUOUS",
                    severity=ValidationSeverity.WARNING,
                    message=f"MAC symbol '{name or '?'}' points to overlapped S19 address 0x{addr:08X}.",
                    artifact="cross",
                    symbol=name or None,
                    address=addr,
                    related_artifacts=["mac", "s19"],
                )
            )

    a2l_by_name: dict[str, dict] = {}
    for tag in a2l_tags:
        name = str(tag.get("name") or "").strip()
        addr = tag.get("address")
        if (
            not isinstance(addr, int)
            or isinstance(addr, bool)
            or addr < 0
            or addr >= max_addr_space
        ):
            continue
        if name:
            a2l_by_name[name.lower()] = tag
        metrics.a2l_total += 1

        raw_eff = tag.get("effective_address")
        if raw_eff is not None:
            if (
                not isinstance(raw_eff, int)
                or isinstance(raw_eff, bool)
                or raw_eff < 0
                or raw_eff >= max_addr_space
            ):
                continue
            eff_addr = int(raw_eff)
        else:
            eff_addr = int(addr)
        raw_asam_len = tag.get("asam_length")
        raw_len = tag.get("length")
        if (
            isinstance(raw_asam_len, int)
            and not isinstance(raw_asam_len, bool)
            and raw_asam_len >= 1
        ):
            span = int(raw_asam_len)
        elif (
            isinstance(raw_len, int)
            and not isinstance(raw_len, bool)
            and raw_len >= 1
        ):
            span = int(raw_len)
        else:
            span = 1

        if tag.get("virtual") is True:
            continue
        if eff_addr == 0:
            if range_in_sorted_ranges(eff_addr, span, range_index):
                metrics.a2l_in_s19 += 1
            continue

        is_ram = str(tag.get("memory_region") or "").strip().lower() == "ram"
        if range_in_sorted_ranges(eff_addr, span, range_index):
            metrics.a2l_in_s19 += 1
        elif not is_ram:
            issues.append(
                ValidationIssue(
                    code="CROSS_A2L_S19_OUT_OF_RANGE",
                    severity=ValidationSeverity.WARNING,
                    message=f"A2L symbol '{name or '?'}' range is not fully present in S19 image.",
                    artifact="cross",
                    symbol=name or None,
                    address=eff_addr,
                    related_artifacts=["a2l", "s19"],
                )
            )
        hit_addr = _span_first_overlap(eff_addr, span, sorted_overlaps)
        if hit_addr is not None:
            issues.append(
                ValidationIssue(
                    code="CROSS_A2L_S19_OVERLAP_AMBIGUOUS",
                    severity=ValidationSeverity.WARNING,
                    message=f"A2L symbol '{name or '?'}' points to overlapped S19 address 0x{hit_addr:08X}.",
                    artifact="cross",
                    symbol=name or None,
                    address=hit_addr,
                    related_artifacts=["a2l", "s19"],
                )
            )

    all_names = set(a2l_by_name).union(set(mac_by_name))
    for lowered_name in _sorted_in_slices(all_names):
        in_a2l = lowered_name in a2l_by_name
        in_mac = lowered_name in mac_by_name
        if in_a2l and in_mac:
            metrics.a2l_mac_intersection += 1
            a2l_addr = a2l_by_name[lowered_name].get("address")
            mac_addr = mac_by_name[lowered_name].get("address")
            if a2l_addr == mac_addr:
                metrics.a2l_mac_address_matches += 1
            else:
                issues.append(
                    ValidationIssue(
                        code="TRIPLE_NAME_ADDRESS_MISMATCH",
                        severity=ValidationSeverity.ERROR,
                        message=(
                            f"Symbol '{lowered_name}' has address mismatch "
                            f"(A2L=0x{int(a2l_addr):08X}, MAC=0x{int(mac_addr):08X})."
                        ),
                        artifact="cross",
                        symbol=lowered_name,
                        related_artifacts=["a2l", "mac", "s19"],
                    )
                )
        elif in_mac:
            issues.append(
                ValidationIssue(
                    code="CROSS_MAC_ONLY_SYMBOL",
                    severity=ValidationSeverity.WARNING,
                    message=f"MAC symbol '{lowered_name}' missing from A2L.",
                    artifact="cross",
                    symbol=lowered_name,
                    related_artifacts=["mac", "a2l"],
                )
            )
        elif in_a2l:
            issues.append(
                ValidationIssue(
                    code="CROSS_A2L_ONLY_SYMBOL",
                    severity=ValidationSeverity.WARNING,
                    message=f"A2L symbol '{lowered_name}' missing from MAC.",
                    artifact="cross",
                    symbol=lowered_name,
                    related_artifacts=["a2l", "mac"],
                )
            )

    fw_prov: dict[str, Any] = {}
    if firmware_filename or s19_ranges or firmware_mem_map is not None:
        fw_prov = {
            "artifact": str(firmware_artifact or "s19"),
            "filename": str(firmware_filename or ""),
            "range_count": len(s19_ranges),
            "byte_count": (
                len(firmware_mem_map)
                if firmware_mem_map is not None
                else sum(max(0, e - s) for s, e in s19_ranges)
            ),
            "has_live_bytes": firmware_mem_map is not None,
        }

    audit_summary = build_audit_summary_v2(
        issues,
        a2l_data=a2l_data,
        a2l_tags=a2l_tags,
        audit_stats=audit_stats,
        firmware_mem_map=firmware_mem_map,
        firmware_provenance=fw_prov,
    )
    return ValidationReport(
        issues=issues,
        coverage=metrics,
        audit_summary=audit_summary,
    )
