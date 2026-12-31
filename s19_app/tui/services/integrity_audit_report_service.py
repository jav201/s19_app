"""Pure headless Integrity Audit v2 Guided Triage report service for s19_app
(10th Reports Hub family).

Renders self-contained **zero-``<script>``** HTML (Calm Dark + Paper Light print
via ``report_style``), Mode-A-safe Markdown, and strict RFC 8259 JSON reports
following the 4-Step Guided Triage layout + 33-Rule ``P0–P3`` Criticality Map:

- **Step 1 — Release Decision & Criticality Summary:** unmistakable release
  verdict hero, 4 clickable ``P0 / P1 / P2 / P3`` criticality bucket cards,
  33-rule completeness guarantee, and 5-domain health strip.
- **Step 2 — Prioritized Action Queue:** ``P0`` release blockers expanded with
  **Side-by-Side VS comparison cards** and **Block-Delimited Memory Region
  Diagrams** (vertical dashed hex address fences + hatched collision slices),
  ``P1`` & ``P2`` compact expandable cards, and ``P3`` benign aliases/subviews
  rolled into **one quiet rollup strip** (eliminating 500-card HTML bloat).
- **Step 3 — Memory Map & Complete 33-Rule Coverage Matrix:** spatial memory
  zones + zero-JS CSS radio filter (``Triggered / All 33 Rules / Passed Only``)
  with exact untruncated raw, emitted, and truncated counts.
- **Step 4 — Compact Criticality Quick Guide & Error Index:** 4-pill quick key
  + zero-JS tier-filtered 1-line index of all 33 rules with native ``<details>``
  ``Details ▾`` deploy buttons and direct ``#rule-XXX`` anchor targets from
  every badge in Steps 1–3.

Security & architectural boundary (``R-RPT-HUB.7``):
- ZERO ``textual``, ``rich``, ``logging``, or ``folio_a2l`` imports.
- ZERO ``<script>`` tags, ZERO inline event handlers, ZERO external URLs / CDN.
- Reuses pinned atomic writer ``_write_report_atomic`` (``LLR-155.3``).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
import json
from pathlib import Path
import re
from typing import Any, Callable, Optional, Tuple

from ...validation.audit_v2 import (
    ActionableCluster,
    AuditSummaryV2,
    TRUNCATION_SENTINEL_CODES,
    build_audit_summary_v2,
    classify_issue_domain,
    run_cross_firmware_forensics,
)
from ...validation.model import ValidationIssue, ValidationSeverity
from ...validation.rule_catalog import (
    CRITICALITY_META,
    CRITICALITY_ORDER,
    RULE_BY_ID,
    RULE_CATALOG,
    build_rule_coverage,
    resolve_rule,
)
from ...version import __version__
from .artifact_diff_report_service import _next_report_filename, _write_report_atomic
from .markdown_safety import md_safe
from .report_style import (
    FilterOption,
    escape_html,
    format_report_utc,
    render_callout,
    render_footer,
    render_html_document,
    render_pill,
    render_status_filter,
)

#: Canonical filename stem for Reports Hub Integrity Audit reports.
INTEGRITY_AUDIT_REPORT_STEM: str = "integrity-audit-report"

#: Filename regexes for Integrity Audit reports.
INTEGRITY_AUDIT_MD_REGEX = re.compile(
    r"^\d{8}T\d{6}Z(?:-\d{2})?-integrity-audit-report\.md\Z"
)
INTEGRITY_AUDIT_HTML_REGEX = re.compile(
    r"^\d{8}T\d{6}Z(?:-\d{2})?-integrity-audit-report\.html\Z"
)

MAX_HTML_CLUSTERS_PER_TIER: int = 40
MAX_MD_FINDINGS_ROWS: int = 250

_TIER_ORDER: dict[str, int] = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}

_GUIDED_CSS: str = """
:root {
  --p0: var(--err); --p0-bg: var(--err-bg); --p0-bd: var(--err-border);
  --p1: var(--hm-pos2-fg); --p1-bg: rgba(245,159,69,.14); --p1-bd: rgba(245,159,69,.42);
  --p2: var(--amber); --p2-bg: var(--warn-bg); --p2-bd: var(--warn-border);
  --p3: var(--info); --p3-bg: var(--info-bg); --p3-bd: var(--info-border);
  --proof: var(--shift); --proof-bg: var(--shift-bg); --proof-bd: var(--shift-border);
  --ok-bd: var(--ok-border);
}
@media print {
  :root {
    --p0: var(--err) !important; --p0-bg: var(--err-bg) !important; --p0-bd: var(--err-border) !important;
    --p1: var(--hm-pos2-fg) !important; --p1-bg: var(--hm-pos2-bg) !important; --p1-bd: var(--warn-border) !important;
    --p2: var(--amber) !important; --p2-bg: var(--warn-bg) !important; --p2-bd: var(--warn-border) !important;
    --p3: var(--info) !important; --p3-bg: var(--info-bg) !important; --p3-bd: var(--info-border) !important;
    --proof: var(--shift) !important; --proof-bg: var(--shift-bg) !important; --proof-bd: var(--shift-border) !important;
    --ok-bd: var(--ok-border) !important;
  }
}
.step-nav { display: flex; flex-wrap: wrap; gap: 6px; padding: 8px 10px; margin: 0 0 16px; background: var(--surface-alt); border: 1px solid var(--border); border-radius: 6px; }
.step-nav a { display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px; border-radius: 5px; font: 600 12px var(--font-sans); color: var(--text); background: var(--surface); border: 1px solid var(--border); text-decoration: none; }
.step-nav a:hover { border-color: var(--accent); color: var(--accent); }
.step-num { display: inline-grid; place-items: center; width: 17px; height: 17px; border-radius: 50%; background: var(--accent-bg); color: var(--accent); font: 800 10.5px var(--font-mono); }
.step-kicker { font: 800 10.5px var(--font-mono); text-transform: uppercase; letter-spacing: 0.08em; color: var(--accent); margin-top: 22px; }
.step-hd { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 6px 14px; margin: 2px 0 12px; padding-bottom: 6px; border-bottom: 2px solid var(--border-strong); }
.step-hd h2 { margin: 0; border: none; padding: 0; text-transform: none; font-size: 1.15rem; color: var(--text-strong); }
.step-hint { font-size: 12px; color: var(--muted); }

/* Step 1 Hero */
.verdict-hero { background: var(--surface-alt); border: 1px solid var(--border); border-left: 6px solid var(--ok); border-radius: 8px; padding: 16px 20px; margin-bottom: 14px; }
.verdict-hero.h-BLOCK { border-color: var(--p0-bd); border-left-color: var(--p0); }
.verdict-hero.h-WARN { border-color: var(--p1-bd); border-left-color: var(--p1); }
.vh-top { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 14px; }
.vh-stamp { display: inline-block; padding: 4px 11px; border-radius: 999px; font: 800 11.5px var(--font-mono); letter-spacing: 0.05em; border: 1px solid transparent; margin-bottom: 6px; }
.vh-stamp.s-BLOCK { background: var(--p0-bg); color: var(--p0); border-color: var(--p0-bd); }
.vh-stamp.s-WARN { background: var(--p1-bg); color: var(--p1); border-color: var(--p1-bd); }
.vh-stamp.s-PASS { background: var(--ok-bg); color: var(--ok); border-color: var(--ok-bd); }
.vh-title { margin: 0 0 5px; font-size: 1.32rem; color: var(--text-strong); }
.vh-sub { margin: 0; font-size: 13px; color: var(--muted); }
.vh-meta { display: flex; flex-direction: column; gap: 3px; font: 11.5px var(--font-mono); color: var(--muted); background: var(--surface); border: 1px solid var(--border); border-radius: 6px; padding: 8px 12px; min-width: 240px; }
.vh-meta strong { color: var(--text); }
.tier-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 12px; }
@media (max-width: 820px) { .tier-grid { grid-template-columns: repeat(2, 1fr); } }
.tier-card { display: block; text-decoration: none; color: var(--text); background: var(--surface); border: 1px solid var(--border); border-top: 4px solid var(--border-strong); border-radius: 7px; padding: 11px 13px; }
.tier-card:hover { border-color: var(--accent); }
.tier-card.p0 { border-top-color: var(--p0); } .tier-card.p1 { border-top-color: var(--p1); } .tier-card.p2 { border-top-color: var(--p2); } .tier-card.p3 { border-top-color: var(--p3); opacity: 0.88; }
.tc-k { font: 800 10.5px var(--font-mono); text-transform: uppercase; letter-spacing: 0.04em; }
.tier-card.p0 .tc-k, .tier-card.p0 .tc-v { color: var(--p0); } .tier-card.p1 .tc-k, .tier-card.p1 .tc-v { color: var(--p1); } .tier-card.p2 .tc-k, .tier-card.p2 .tc-v { color: var(--p2); } .tier-card.p3 .tc-k, .tier-card.p3 .tc-v { color: var(--p3); }
.tc-v { font: 800 1.75rem/1.15 var(--font-mono); margin: 3px 0; }
.tc-d { font-size: 11.5px; color: var(--muted); }
.guarantee { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; background: var(--surface); border: 1px solid var(--border); border-radius: 6px; padding: 8px 12px; font-size: 12px; margin-bottom: 12px; }
.dom-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; }
@media (max-width: 860px) { .dom-grid { grid-template-columns: repeat(auto-fit, minmax(165px, 1fr)); } }
.dom-pill { background: var(--surface); border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px; }
.dom-top { display: flex; justify-content: space-between; align-items: center; gap: 6px; margin-bottom: 3px; }
.dom-name { font-size: 11.5px; font-weight: 700; color: var(--text-strong); }
.dom-sub { font: 11px var(--font-mono); color: var(--muted); }

/* Rule Badges */
.rule-badge, .rule-static { display: inline-flex; align-items: stretch; border-radius: 5px; overflow: hidden; border: 1px solid var(--border-strong); font: 800 11px/1 var(--font-mono); text-decoration: none; white-space: nowrap; vertical-align: middle; }
.rb-t { padding: 4px 6px; }
.rb-i { padding: 4px 7px; background: var(--surface); color: var(--text-strong); }
.rule-badge.p0, .rule-static.p0 { border-color: var(--p0-bd); } .rule-badge.p0 .rb-t, .rule-static.p0 .rb-t { background: var(--p0); color: var(--bg); }
.rule-badge.p1, .rule-static.p1 { border-color: var(--p1-bd); } .rule-badge.p1 .rb-t, .rule-static.p1 .rb-t { background: var(--p1); color: var(--bg); }
.rule-badge.p2, .rule-static.p2 { border-color: var(--p2-bd); } .rule-badge.p2 .rb-t, .rule-static.p2 .rb-t { background: var(--p2); color: var(--bg); }
.rule-badge.p3, .rule-static.p3 { border-color: var(--p3-bd); } .rule-badge.p3 .rb-t, .rule-static.p3 .rb-t { background: var(--p3); color: var(--bg); }
.proof-pill { display: inline-block; padding: 2px 7px; border-radius: 4px; font: 800 10.5px var(--font-mono); background: var(--proof-bg); color: var(--proof); border: 1px solid var(--proof-bd); }

/* Step 2 Action Queue + Side-by-Side VS + Delimited Memory Blocks */
.qbar { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; padding: 9px 13px; border-radius: 7px; margin: 12px 0 8px; background: var(--surface-alt); border: 1px solid var(--border); border-left: 4px solid var(--border-strong); }
.qbar.p0 { border-left-color: var(--p0); } .qbar.p1 { border-left-color: var(--p1); } .qbar.p2 { border-left-color: var(--p2); }
.qbar-title { font-weight: 800; font-size: 13.5px; color: var(--text-strong); }
.qbar-sub { font-size: 12px; color: var(--muted); }
details.tcard { background: var(--surface); border: 1px solid var(--border); border-left: 4px solid var(--border-strong); border-radius: 7px; margin-bottom: 10px; overflow: hidden; }
details.tcard.p0 { border-left-color: var(--p0); } details.tcard.p1 { border-left-color: var(--p1); } details.tcard.p2 { border-left-color: var(--p2); }
details.tcard > summary { cursor: pointer; list-style: none; padding: 10px 14px; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; }
details.tcard > summary::-webkit-details-marker { display: none; }
details.tcard > summary:hover { background: var(--surface-alt); }
.tcard-body { padding: 12px 15px 14px; border-top: 1px solid var(--border); background: var(--surface-alt); display: flex; flex-direction: column; gap: 10px; }

.vs-grid { display: grid; grid-template-columns: 1fr auto 1fr; gap: 10px; align-items: stretch; }
@media (max-width: 820px) { .vs-grid { grid-template-columns: 1fr; } .vs-mid { flex-direction: row !important; justify-content: center; } }
.vs-col { background: var(--surface); border: 1px solid var(--border); border-radius: 7px; padding: 10px 12px; display: flex; flex-direction: column; gap: 4px; }
.vs-col.left { border-top: 3px solid var(--accent); } .vs-col.right { border-top: 3px solid var(--ok); }
.vs-eye { font: 700 10px var(--font-mono); text-transform: uppercase; color: var(--muted); }
.vs-ttl { font: 800 12.5px var(--font-mono); color: var(--text-strong); padding-bottom: 4px; border-bottom: 1px solid var(--border); }
.vs-row { display: flex; justify-content: space-between; gap: 8px; font-size: 12px; padding: 1px 0; }
.vs-k { color: var(--muted); white-space: nowrap; }
.vs-v { font-family: var(--font-mono); text-align: right; word-break: break-word; }
.vs-v.hi-p0 { color: var(--p0); font-weight: 700; } .vs-v.hi-p1 { color: var(--p1); font-weight: 700; } .vs-v.hi-p2 { color: var(--p2); font-weight: 700; }
.vs-mid { display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 5px; min-width: 96px; }
.vs-orb { width: 30px; height: 30px; border-radius: 50%; display: grid; place-items: center; background: var(--surface); border: 1.5px solid var(--border-strong); font: 800 10.5px var(--font-mono); color: var(--text-strong); }
.vs-delta { padding: 2px 7px; border-radius: 5px; font: 800 10px var(--font-mono); text-align: center; border: 1px solid transparent; white-space: nowrap; }
.vs-delta.p0 { background: var(--p0-bg); color: var(--p0); border-color: var(--p0-bd); }
.vs-delta.p1 { background: var(--p1-bg); color: var(--p1); border-color: var(--p1-bd); }
.vs-delta.p2 { background: var(--p2-bg); color: var(--p2); border-color: var(--p2-bd); }

.mem-diag { background: var(--surface); border: 1px solid var(--border); border-radius: 7px; padding: 10px 12px; }
.mem-head { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px; font: 700 11px var(--font-mono); margin-bottom: 8px; }
.mem-row { display: grid; grid-template-columns: 104px 1fr; gap: 8px; align-items: center; margin-bottom: 5px; }
.mem-lbl { font: 700 10.5px var(--font-mono); color: var(--muted); text-align: right; white-space: nowrap; }
.mem-ruler { position: relative; height: 28px; border-bottom: 1px solid var(--border-strong); }
.mem-tick { position: absolute; bottom: 2px; display: flex; flex-direction: column; line-height: 1.1; white-space: nowrap; font: 10px var(--font-mono); }
.mem-tick.tl { transform: translateX(0); } .mem-tick.tlp { transform: translateX(0); padding-left: 5px; }
.mem-tick.tm { transform: translateX(-50%); text-align: center; }
.mem-tick.tr { transform: translateX(-100%); text-align: right; } .mem-tick.trp { transform: translateX(-100%); text-align: right; padding-right: 5px; }
.mem-tick.danger { color: var(--p0); font-weight: 700; }
.mem-canvas { position: relative; height: 30px; background: var(--surface-alt); border: 1px solid var(--border); border-radius: 4px; overflow: hidden; }
.mem-fence { position: absolute; top: 0; bottom: 0; border-left: 1.5px dashed var(--border-strong); z-index: 4; pointer-events: none; }
.mem-fence.danger { border-left: 2px dashed var(--p0); }
.mblk { position: absolute; top: 3px; bottom: 3px; border-radius: 3px; display: flex; align-items: center; justify-content: center; padding: 0 5px; font: 700 10.5px var(--font-mono); overflow: hidden; white-space: nowrap; text-overflow: ellipsis; border: 1.5px solid transparent; z-index: 2; }
.mblk.a { background: rgba(145,171,236,.22); border-color: var(--accent); color: var(--text-strong); }
.mblk.b { background: rgba(84,239,174,.18); border-color: var(--ok); color: var(--text-strong); }
.mblk.ov { background: repeating-linear-gradient(-45deg, rgba(255,107,107,.34), rgba(255,107,107,.34) 6px, rgba(255,107,107,.16) 6px, rgba(255,107,107,.16) 12px); border-color: var(--p0); color: var(--text-strong); z-index: 3; }
.mblk.empty { background: transparent; border: 1px dashed var(--border-strong); color: var(--muted); }

.fix-box { background: var(--ok-bg); border: 1px solid var(--ok-bd); border-radius: 6px; padding: 8px 11px; font-size: 12.5px; }
details.raw-drawer { background: var(--surface); border: 1px solid var(--border); border-radius: 6px; }
details.raw-drawer > summary { cursor: pointer; padding: 6px 10px; font: 600 11.5px var(--font-mono); color: var(--accent); }
.p3-rollup { background: var(--surface-alt); border: 1px dashed var(--border-strong); border-radius: 7px; padding: 11px 14px; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; margin-top: 8px; }

/* Step 3 Atlas */
.atlas-bar { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }
.atlas-seg { flex: 1 1 210px; background: var(--surface-alt); border: 1px solid var(--border); border-left: 5px solid var(--ok); border-radius: 6px; padding: 9px 12px; }
.atlas-seg.p0 { border-left-color: var(--p0); } .atlas-seg.p1 { border-left-color: var(--p1); } .atlas-seg.p3 { border-left-color: var(--p3); }
.atlas-seg-name { font: 800 12px var(--font-mono); color: var(--text-strong); }
.atlas-seg-rng { font: 11px var(--font-mono); color: var(--muted); margin: 2px 0 5px; }

/* Step 4 Compact Quick Guide + Native Deploy Button */
.qk-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin-bottom: 12px; }
@media (max-width: 820px) { .qk-grid { grid-template-columns: repeat(2, 1fr); } }
.qk-card { background: var(--surface-alt); border: 1px solid var(--border); border-left: 4px solid var(--border-strong); border-radius: 6px; padding: 7px 10px; }
.qk-card.p0 { border-left-color: var(--p0); } .qk-card.p1 { border-left-color: var(--p1); } .qk-card.p2 { border-left-color: var(--p2); } .qk-card.p3 { border-left-color: var(--p3); }
.qk-lbl { font: 800 11px var(--font-mono); color: var(--text-strong); }
.qk-txt { font-size: 11.5px; color: var(--muted); }
.qr-list { border: 1px solid var(--border); border-radius: 7px; background: var(--surface); overflow: hidden; }
details.qr-item { border-bottom: 1px solid var(--border); }
details.qr-item:last-child { border-bottom: none; }
details.qr-item:target { background: var(--accent-bg); box-shadow: inset 3px 0 0 var(--accent); }
details.qr-item > summary { cursor: pointer; list-style: none; padding: 7px 12px; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; }
details.qr-item > summary::-webkit-details-marker { display: none; }
details.qr-item > summary:hover { background: var(--surface-alt); }
.deploy-btn { padding: 2px 8px; border-radius: 5px; border: 1px solid var(--border-strong); background: var(--surface-alt); color: var(--accent); font: 700 11px var(--font-mono); white-space: nowrap; }
details.qr-item[open] .deploy-btn { background: var(--accent-bg); border-color: var(--accent); }
.qr-detail { padding: 10px 14px 12px; background: var(--surface-alt); border-top: 1px solid var(--border); }
.qr-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin-top: 6px; font-size: 12px; }
@media (max-width: 820px) { .qr-grid { grid-template-columns: 1fr; } }
.qr-lbl { font: 700 10px var(--font-mono); text-transform: uppercase; color: var(--muted); margin-bottom: 2px; }
@media print { .step-nav, .deploy-btn { display: none !important; } .verdict-hero, .tcard, .mem-diag { break-inside: avoid; } }
"""


def _md(value: object, *, limit: int = 240) -> str:
    return md_safe(str(value or ""), limit=limit)


def _norm_sev(sev: Any) -> str:
    if isinstance(sev, ValidationSeverity):
        return sev.value.upper()
    return str(sev or "INFO").strip().upper()


def _fmt_addr(addr: Optional[int]) -> str:
    if isinstance(addr, int) and not isinstance(addr, bool):
        return f"0x{addr:08X}"
    return "—"


def _rule_badge_html(rule_id: str) -> str:
    r = RULE_BY_ID.get(rule_id) or RULE_BY_ID["STR-007"]
    cls = r.criticality.lower()
    return (
        f'<a class="rule-badge {cls}" href="#rule-{escape_html(r.rule_id)}" '
        f'title="{escape_html(r.title)} — jump to Quick Guide">'
        f'<span class="rb-t">{escape_html(r.criticality)}</span>'
        f'<span class="rb-i">{escape_html(r.rule_id)}</span></a>'
    )


def _extract_loaded_fw_context(
    loaded_file: Any,
) -> Tuple[Optional[Mapping[int, int]], list[Tuple[int, int]], str]:
    if loaded_file is None:
        return None, [], ""
    mem_map = getattr(loaded_file, "mem_map", None)
    ranges = getattr(loaded_file, "ranges", None)
    path_val = getattr(loaded_file, "path", None)
    fw_name = Path(path_val).name if path_val is not None else ""
    range_list = (
        [(int(s), int(e)) for s, e in ranges]
        if isinstance(ranges, Sequence) and not isinstance(ranges, (str, bytes))
        else []
    )
    return (
        mem_map if isinstance(mem_map, Mapping) else None,
        range_list,
        fw_name,
    )


def ensure_audit_summary(
    report: Any,
    *,
    a2l_data: Optional[Mapping[str, Any]] = None,
    a2l_records: Optional[Sequence[Mapping[str, Any]]] = None,
    loaded_file: Any = None,
    firmware_name: str = "",
) -> Tuple[AuditSummaryV2, list[ValidationIssue]]:
    """Return ``(AuditSummaryV2, effective_issues)``, enriching with live firmware
    forensics when a loaded image memory map is available."""
    raw_issues = list(getattr(report, "issues", ()) or ())
    mem_map, s19_ranges, loaded_name = _extract_loaded_fw_context(loaded_file)
    eff_fw_name = firmware_name or loaded_name

    existing = getattr(report, "audit_summary", None)
    tags: list[Mapping[str, Any]] = []
    if a2l_records is not None:
        tags = [t for t in a2l_records if isinstance(t, Mapping)]
    elif isinstance(a2l_data, Mapping):
        tags = [t for t in (a2l_data.get("tags") or ()) if isinstance(t, Mapping)]

    if isinstance(existing, AuditSummaryV2):
        has_live = bool(existing.firmware_provenance.get("has_live_bytes"))
        live_non_sentinel = sum(
            1 for i in raw_issues if str(i.code) not in TRUNCATION_SENTINEL_CODES
        )
        stale_issues = sum(existing.emitted_counts_by_code.values()) != live_non_sentinel
        if (mem_map is not None and not has_live and tags) or stale_issues:
            merged = list(raw_issues)
            if mem_map is not None and not has_live and tags:
                extra_cross = run_cross_firmware_forensics(
                    a2l_data, tags, s19_ranges, mem_map
                )
                seen_keys = {(i.code, i.symbol, i.address) for i in raw_issues}
                for ex in extra_cross:
                    k = (ex.code, ex.symbol, ex.address)
                    if k not in seen_keys:
                        seen_keys.add(k)
                        merged.append(ex)
            merged_stats: dict[str, Any] = {
                "raw_counts_by_code": dict(existing.raw_counts_by_code),
                "raw_counts_by_severity": dict(existing.raw_counts_by_severity),
                "pair_cap_hit": existing.pair_cap_hit,
            }
            fw_prov = dict(existing.firmware_provenance)
            if mem_map is not None and not has_live:
                fw_prov.update(
                    {
                        "filename": eff_fw_name or fw_prov.get("filename", ""),
                        "range_count": len(s19_ranges) or fw_prov.get("range_count", 0),
                        "byte_count": len(mem_map),
                        "has_live_bytes": True,
                    }
                )
            rebuilt = build_audit_summary_v2(
                merged,
                a2l_data=a2l_data,
                a2l_tags=tags,
                audit_stats=merged_stats,
                firmware_mem_map=mem_map,
                firmware_provenance=fw_prov,
            )
            return rebuilt, merged
        return existing, raw_issues

    merged = list(raw_issues)
    if mem_map is not None and tags:
        extra_cross = run_cross_firmware_forensics(a2l_data, tags, s19_ranges, mem_map)
        seen_keys = {(i.code, i.symbol, i.address) for i in merged}
        for ex in extra_cross:
            k = (ex.code, ex.symbol, ex.address)
            if k not in seen_keys:
                seen_keys.add(k)
                merged.append(ex)
    fw_prov = (
        {
            "filename": eff_fw_name,
            "range_count": len(s19_ranges),
            "byte_count": len(mem_map) if mem_map is not None else 0,
            "has_live_bytes": mem_map is not None,
        }
        if (eff_fw_name or s19_ranges or mem_map is not None)
        else {}
    )
    summary = build_audit_summary_v2(
        merged,
        a2l_data=a2l_data,
        a2l_tags=tags,
        firmware_mem_map=mem_map,
        firmware_provenance=fw_prov,
    )
    return summary, merged


def _build_vs_html(
    left_label: str,
    left_title: str,
    left_rows: list[Tuple[str, str, bool]],
    right_label: str,
    right_title: str,
    right_rows: list[Tuple[str, str, bool]],
    delta_badge: str,
    tier_cls: str,
) -> str:
    def _mk_rows(rows: list[Tuple[str, str, bool]]) -> str:
        return "".join(
            f'<div class="vs-row"><span class="vs-k">{escape_html(k)}</span>'
            f'<span class="vs-v{f" hi-{tier_cls}" if hi else ""}">{escape_html(v, limit=180)}</span></div>'
            for k, v, hi in rows
        )

    return (
        '<div class="vs-grid">'
        f'<div class="vs-col left"><div class="vs-eye">{escape_html(left_label)}</div>'
        f'<div class="vs-ttl">{escape_html(left_title, limit=80)}</div>{_mk_rows(left_rows)}</div>'
        f'<div class="vs-mid"><div class="vs-orb">VS</div>'
        f'<div class="vs-delta {tier_cls}">{escape_html(delta_badge, limit=32)}</div></div>'
        f'<div class="vs-col right"><div class="vs-eye">{escape_html(right_label)}</div>'
        f'<div class="vs-ttl">{escape_html(right_title, limit=80)}</div>{_mk_rows(right_rows)}</div>'
        '</div>'
    )


def _build_mem_blocks_html(
    title: str,
    ticks: list[Tuple[float, str, str, str, bool]],
    tracks: list[Tuple[str, list[Tuple[float, float, str, str]]]],
) -> str:
    fences = "".join(
        f'<div class="mem-fence{" danger" if danger else ""}" style="left:{pct:.1f}%"></div>'
        for pct, _a, _l, _al, danger in ticks
    )
    tick_els = "".join(
        f'<div class="mem-tick {align}{" danger" if danger else ""}" style="left:{pct:.1f}%">'
        f'<span>{escape_html(addr)}</span><span style="font-size:9.5px;opacity:.85">{escape_html(lbl)}</span></div>'
        for pct, addr, lbl, align, danger in ticks
    )
    track_html: list[str] = []
    for name, blocks in tracks:
        blks = "".join(
            f'<div class="mblk {cls}" style="left:{l:.1f}%;width:{max(w, 0.0):.1f}%" '
            f'title="{escape_html(txt)}"><span>{escape_html(txt, limit=64)}</span></div>'
            for l, w, cls, txt in blocks
            if w > 0.1
        )
        track_html.append(
            f'<div class="mem-row"><div class="mem-lbl">{escape_html(name)}</div>'
            f'<div class="mem-canvas">{fences}{blks}</div></div>'
        )
    return (
        '<div class="mem-diag">'
        f'<div class="mem-head"><span>{escape_html(title)}</span>'
        '<span class="muted">Blue: Symbol A &middot; Green: Peer/S19 &middot; Hatched Red: Collision</span></div>'
        f'<div class="mem-row"><div class="mem-lbl">Boundary</div><div class="mem-ruler">{tick_els}</div></div>'
        f'{"".join(track_html)}</div>'
    )


def _render_cluster_card_html(
    cl: ActionableCluster,
    sym_lookup: Mapping[str, Mapping[str, Any]],
    *,
    open_by_default: bool,
) -> str:
    rule = resolve_rule(cl.code, cl.severity)
    tier_cls = rule.criticality.lower()
    rng = (
        f"{_fmt_addr(cl.addr_start)}..{_fmt_addr(cl.addr_end)}"
        if isinstance(cl.addr_start, int) and isinstance(cl.addr_end, int) and cl.addr_end > cl.addr_start
        else (_fmt_addr(cl.addr_start) if isinstance(cl.addr_start, int) else "(Global)")
    )
    sec_rules: list[str] = []
    for sf in cl.sample_findings:
        sr = resolve_rule(str(sf.get("code") or ""), str(sf.get("severity") or ""))
        if sr.rule_id != rule.rule_id and sr.rule_id not in sec_rules:
            sec_rules.append(sr.rule_id)
    sec_badges = "".join(_rule_badge_html(rid) for rid in sec_rules[:3])
    proof_badge = f'<span class="proof-pill">{escape_html(cl.proof_tag)}</span>' if cl.proof_tag else ""

    # Side-by-Side VS Panel + Delimited Memory Region Blocks
    geom = cl.geometry or {}
    mem_html = ""
    if geom.get("a_span_bytes") and geom.get("b_span_bytes"):
        sym_a = str(geom.get("symbol_a") or (cl.symbols[0] if cl.symbols else "Symbol A"))
        sym_b = str(geom.get("symbol_b") or (cl.symbols[1] if len(cl.symbols) > 1 else "Symbol B"))
        a_span = int(geom["a_span_bytes"])
        b_span = int(geom["b_span_bytes"])
        gap = int(geom.get("gap_bytes") or 0)
        ov = int(geom.get("overlap_bytes") or 0)
        tag_a = sym_lookup.get(sym_a) or {}
        tag_b = sym_lookup.get(sym_b) or {}
        left_rows = [
            ("Address Range", f"{geom.get('a_start', '—')}..{geom.get('a_end', '—')}", True),
            ("Declared Size", f"{a_span:,} B", True),
            ("Layout / Type", f"{tag_a.get('record_layout_name') or tag_a.get('deposit') or '—'} · {tag_a.get('datatype') or tag_a.get('decode_type') or '—'}", False),
        ]
        right_rows = [
            ("Peer Range", f"{geom.get('b_start', '—')}..{geom.get('b_end', '—')}", True),
            ("Actual Linker Gap", f"{gap:,} B (0x{gap:X})", True),
            ("Live Evidence", cl.proof_summary or f"Layout: {tag_b.get('record_layout_name') or tag_b.get('deposit') or '—'}", bool(cl.proof_summary)),
        ]
        if geom.get("header_bytes_hex"):
            right_rows.append(("Live Flash @ Start", str(geom["header_bytes_hex"]), True))
        vs_html = _build_vs_html(
            "Symbol A · Declared (A2L)", sym_a, left_rows,
            "Symbol B · Adjacent Peer & Live S19", sym_b, right_rows,
            f"+{ov:,} B OVERLAP" if ov > 0 else "COLLISION",
            tier_cls,
        )
        if ov > 0:
            total = max(a_span, gap + b_span, 1)
            b_start_pct = min(92.0, max(6.0, (gap / total) * 100.0)) if gap > 0 else 0.0
            a_end_pct = min(100.0, (a_span / total) * 100.0)
            ov_end_pct = min(100.0, max(b_start_pct + 4.5, ((gap + min(ov, b_span)) / total) * 100.0))
            b_end_pct = min(100.0, max(ov_end_pct, ((gap + b_span) / total) * 100.0))
            ticks = [
                (0.0, str(geom.get("a_start", "")), "A start", "tl", False),
                (b_start_pct, str(geom.get("b_start", "")), f"B start (gap {gap:,} B)", "trp", True),
                (ov_end_pct, str(geom.get("a_end", "")) if a_end_pct <= b_end_pct else str(geom.get("b_end", "")), f"Overlap {ov:,} B", "tlp", True),
                (100.0, str(geom.get("b_end", "")) if b_end_pct >= a_end_pct else str(geom.get("a_end", "")), "Span end", "tr", False),
            ]
            mem_html = _build_mem_blocks_html(
                f"Memory Region Blocks — {cl.segment} (Delimited Boundaries)",
                ticks,
                [
                    ("Symbol A (A2L)", [(0.0, b_start_pct, "a", f"{sym_a} ({gap:,} B)"), (b_start_pct, max(4.5, a_end_pct - b_start_pct), "ov", f"+{ov:,} B")]),
                    ("Symbol B (Peer)", [(b_start_pct, max(4.5, ov_end_pct - b_start_pct), "ov", f"{ov:,} B hit"), (ov_end_pct, max(0.0, b_end_pct - ov_end_pct), "b", f"{sym_b}")]),
                ],
            )
    else:
        lead_sym = cl.symbols[0] if cl.symbols else ""
        tag = sym_lookup.get(lead_sym) or {}
        sf0 = cl.sample_findings[0] if cl.sample_findings else {}
        det = sf0.get("details") if isinstance(sf0.get("details"), Mapping) else {}
        left_rows = [
            ("Symbol / Target", lead_sym or cl.domain, False),
            ("Location", f"{rng} · {cl.segment}", False),
            ("Declared Type", f"{tag.get('datatype') or tag.get('decode_type') or '—'} · {tag.get('record_layout_name') or tag.get('deposit') or '—'}", False),
        ]
        right_rows = [
            ("Engine Code", cl.code, True),
            ("Observed Detail", str(sf0.get("message") or cl.title), True),
            ("Exact Occurrences", f"{cl.finding_count:,}", False),
        ]
        vs_html = _build_vs_html(
            "Declared / Expected (A2L)", lead_sym or rule.title, left_rows,
            "Observed / Live Verification", cl.proof_tag or rule.rule_id, right_rows,
            f"{rule.criticality} · {rule.rule_id}",
            tier_cls,
        )
        # Delimited block diagram for partial out-of-range symbols!
        if cl.code == "CROSS_S19_PARTIAL_OUT_OF_RANGE" and det.get("span_bytes") and det.get("present_bytes"):
            span_b = max(1, int(det["span_bytes"]))
            pres_b = max(0, min(span_b, int(det["present_bytes"])))
            pres_pct = max(8.0, min(92.0, (pres_b / span_b) * 100.0))
            miss_b = span_b - pres_b
            a0 = cl.addr_start if isinstance(cl.addr_start, int) else 0
            ticks = [
                (0.0, _fmt_addr(a0), "Start", "tl", False),
                (pres_pct, _fmt_addr(a0 + pres_b), f"S19 ends ({pres_b} B)", "trp", True),
                (100.0, _fmt_addr(a0 + span_b), f"A2L end (+{miss_b} B)", "tr", True),
            ]
            mem_html = _build_mem_blocks_html(
                f"Memory Region Blocks — {lead_sym} A2L Span vs S19 Mapped Coverage",
                ticks,
                [
                    ("A2L Span", [(0.0, pres_pct, "a", f"{pres_b} B"), (pres_pct, 100.0 - pres_pct, "ov", f"{miss_b} B outside S19")]),
                    ("S19 Image", [(0.0, pres_pct, "b", "Present"), (pres_pct, 100.0 - pres_pct, "empty", "No S-record data")]),
                ],
            )

    raw_rows = "".join(
        "<tr>"
        f"<td>{_rule_badge_html(resolve_rule(str(sf.get('code') or ''), str(sf.get('severity') or '')).rule_id)}</td>"
        f'<td class="mono">{escape_html(str(sf.get("code") or ""))}</td>'
        f'<td class="mono">{escape_html(str(sf.get("symbol") or "—"))}</td>'
        f'<td class="addr">{escape_html(str(sf.get("address") or "—"))}</td>'
        f'<td class="num mono">{escape_html(str(sf["line_number"]) if sf.get("line_number") is not None else "—")}</td>'
        f'<td>{escape_html(str(sf.get("message") or ""), limit=260)}</td>'
        "</tr>"
        for sf in cl.sample_findings
    )
    raw_drawer = (
        '<details class="raw-drawer">'
        f'<summary>Raw findings ({len(cl.sample_findings)} of {cl.finding_count:,})</summary>'
        '<div style="padding:8px 10px"><div class="table-wrap"><table class="data"><thead><tr>'
        '<th>Rule</th><th>Code</th><th>Symbol</th><th>Address</th><th class="num">Line</th><th>Message</th>'
        f'</tr></thead><tbody>{raw_rows or "<tr><td colspan=6 class=muted>No rows.</td></tr>"}</tbody></table></div></div>'
        '</details>'
    )
    open_attr = " open" if open_by_default else ""
    return (
        f'<details class="tcard {tier_cls}" id="cluster-{escape_html(cl.cluster_id)}"{open_attr}>'
        "<summary>"
        '<div style="display:flex;flex-wrap:wrap;align-items:center;gap:7px;flex:1 1 380px">'
        f'<span class="chev"></span>{_rule_badge_html(rule.rule_id)}{sec_badges}'
        f'<strong class="sym">{escape_html(cl.title, limit=130)}</strong>'
        "</div>"
        '<div style="display:flex;flex-wrap:wrap;align-items:center;gap:7px">'
        f'{proof_badge}<span class="mono muted" style="font-size:11.5px">{escape_html(cl.segment)} &middot; {escape_html(rng)}</span>'
        "</div>"
        "</summary>"
        '<div class="tcard-body">'
        f"{vs_html}{mem_html}"
        f'<div class="fix-box"><strong>Recommended Fix:</strong> {escape_html(cl.recommended_action or rule.action)}</div>'
        f"{raw_drawer}"
        "</div></details>"
    )


def render_integrity_audit_md(
    report: Any,
    *,
    a2l_data: Optional[Mapping[str, Any]] = None,
    a2l_records: Optional[Sequence[Mapping[str, Any]]] = None,
    loaded_file: Any = None,
    firmware_name: str = "",
    a2l_name: str = "",
    mac_name: str = "",
    generated_at: Optional[datetime] = None,
) -> str:
    """Render an Integrity Audit v2 report in Mode-A-safe Markdown with P0-P3 criticality."""
    summary, issues = ensure_audit_summary(
        report,
        a2l_data=a2l_data,
        a2l_records=a2l_records,
        loaded_file=loaded_file,
        firmware_name=firmware_name,
    )
    cov_metrics = getattr(report, "coverage", None)
    rule_cov = build_rule_coverage(summary.raw_counts_by_code, summary.truncated_by_code)
    tier_counts = rule_cov["criticality_counts"]
    ts_str = format_report_utc(generated_at)
    fw_label = firmware_name or str(summary.firmware_provenance.get("filename") or "") or "—"
    a2l_label = a2l_name or (
        Path(str(a2l_data["path"])).name
        if isinstance(a2l_data, Mapping) and a2l_data.get("path")
        else "—"
    )
    mac_label = mac_name or "—"

    lines: list[str] = [
        f"# Integrity Audit Report (v{summary.schema_version})",
        "",
        f"- **Overall Verdict:** `{summary.overall_verdict}`",
        f"- **Criticality (P0–P3):** P0 Blocker={tier_counts['P0']}, P1 High={tier_counts['P1']}, P2 Medium={tier_counts['P2']}, P3 Info={tier_counts['P3']}",
        f"- **Rule Coverage:** {rule_cov['total_rules']} rules checked ({rule_cov['passed_rules']} passed, {rule_cov['triggered_rules']} triggered)",
        f"- **Generated (UTC):** {ts_str}",
        f"- **Tool:** s19_app v{__version__}",
        f"- **Firmware:** {_md(fw_label)}",
        f"- **A2L:** {_md(a2l_label)}",
        f"- **MAC:** {_md(mac_label)}",
    ]
    if cov_metrics is not None:
        lines.append(
            f"- **Coverage:** A2L->S19 {cov_metrics.a2l_in_s19}/{cov_metrics.a2l_total} ({cov_metrics.a2l_in_s19_pct():.1f}%) | "
            f"MAC->S19 {cov_metrics.mac_in_s19}/{cov_metrics.mac_total} ({cov_metrics.mac_in_s19_pct():.1f}%) | "
            f"A2L<->MAC {cov_metrics.a2l_mac_address_matches}/{cov_metrics.a2l_mac_intersection} ({cov_metrics.a2l_mac_match_pct():.1f}%)"
        )

    lines.extend(
        [
            "",
            "## 1. Verification Gates (5 Domains)",
            "",
            "| Domain | Status | Errors | Warnings | Info | Truncated | Clusters |",
            "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for g in summary.gates:
        lines.append(
            f"| `{g.domain}` | **{g.status}** | {g.errors} | {g.warnings} | {g.infos} | {g.truncated} | {g.clusters} |"
        )

    lines.extend(["", "## 2. Untruncated Code Accounting", ""])
    if summary.raw_counts_by_code:
        lines.extend(
            [
                "| Tier | Rule ID | Code | Domain | Exact Raw | Emitted | Truncated Delta |",
                "| --- | --- | --- | --- | ---: | ---: | ---: |",
            ]
        )
        for code, raw_cnt in sorted(summary.raw_counts_by_code.items()):
            r = resolve_rule(code)
            emit_cnt = int(summary.emitted_counts_by_code.get(code, 0))
            trunc_cnt = int(summary.truncated_by_code.get(code, max(0, raw_cnt - emit_cnt)))
            lines.append(
                f"| `{r.criticality}` | `{r.rule_id}` | {_md(code, limit=96)} | `{r.domain}` | {raw_cnt} | {emit_cnt} | {trunc_cnt} |"
            )
    else:
        lines.append("_No findings recorded — all 33 rules passed._")

    lines.extend(["", "## 3. Spatial Memory Atlas", ""])
    if summary.segments_atlas:
        lines.extend(
            [
                "| Zone / Segment | Address Range | Errors | Warnings | Info | Clusters |",
                "| --- | --- | ---: | ---: | ---: | ---: |",
            ]
        )
        for z in summary.segments_atlas:
            rng = (
                f"`{_fmt_addr(z.get('base'))}..{_fmt_addr(z.get('end'))}`"
                if isinstance(z.get("base"), int) and isinstance(z.get("end"), int)
                else "—"
            )
            lines.append(
                f"| {_md(str(z.get('name') or '?'), limit=96)} | {rng} | "
                f"{int(z.get('errors', 0))} | {int(z.get('warnings', 0))} | "
                f"{int(z.get('infos', 0))} | {len(z.get('cluster_ids') or ())} |"
            )
    else:
        lines.append("_No segments declared._")

    lines.extend(["", "## 4. Actionable Root-Cause Clusters", ""])
    actionable = [c for c in summary.island_clusters if resolve_rule(c.code, c.severity).criticality != "P3"]
    if actionable:
        lines.extend(
            [
                "| ID | Rule | Domain | Segment | Address Range | Findings | Proof |",
                "| --- | --- | --- | --- | --- | ---: | --- |",
            ]
        )
        for cl in actionable[:50]:
            r = resolve_rule(cl.code, cl.severity)
            rng = (
                f"`{_fmt_addr(cl.addr_start)}..{_fmt_addr(cl.addr_end)}`"
                if isinstance(cl.addr_start, int) and isinstance(cl.addr_end, int) and cl.addr_end > cl.addr_start
                else (f"`{_fmt_addr(cl.addr_start)}`" if isinstance(cl.addr_start, int) else "(Global)")
            )
            proof_col = cl.proof_tag or cl.root_cause_code
            safe_proof = f"`{proof_col}`" if re.fullmatch(r"[A-Z0-9_]+", proof_col) else _md(proof_col, limit=80)
            lines.append(
                f"| `{cl.cluster_id}` | `{r.criticality} · {r.rule_id}` | `{cl.domain}` | "
                f"{_md(cl.segment, limit=80)} | {rng} | {cl.finding_count} | {safe_proof} |"
            )
    else:
        lines.append("_Zero P0/P1/P2 actionable clusters._")

    lines.extend(["", "## 5. Detailed Findings", ""])
    if issues:
        lines.extend(
            [
                "| Tier | Rule ID | Code | Symbol | Address | Line | Message |",
                "| --- | --- | --- | --- | --- | ---: | --- |",
            ]
        )
        for issue in issues[:MAX_MD_FINDINGS_ROWS]:
            r = resolve_rule(issue.code, _norm_sev(issue.severity))
            ln_txt = str(issue.line_number) if issue.line_number is not None else "—"
            lines.append(
                f"| `{r.criticality}` | `{r.rule_id}` | {_md(issue.code, limit=80)} | "
                f"{_md(issue.symbol or '—', limit=96)} | `{_fmt_addr(issue.address)}` | "
                f"{ln_txt} | {_md(issue.message, limit=240)} |"
            )
    else:
        lines.append("_No detailed findings._")

    return "\n".join(lines).replace("\r\n", "\n") + "\n"


def render_integrity_audit_html(
    report: Any,
    *,
    a2l_data: Optional[Mapping[str, Any]] = None,
    a2l_records: Optional[Sequence[Mapping[str, Any]]] = None,
    loaded_file: Any = None,
    firmware_name: str = "",
    a2l_name: str = "",
    mac_name: str = "",
    generated_at: Optional[datetime] = None,
    light_default: bool = False,
) -> str:
    """Render a zero-``<script>`` 4-Step Guided Triage HTML report with 33-Rule Criticality Map."""
    summary, issues = ensure_audit_summary(
        report,
        a2l_data=a2l_data,
        a2l_records=a2l_records,
        loaded_file=loaded_file,
        firmware_name=firmware_name,
    )
    rule_cov = build_rule_coverage(summary.raw_counts_by_code, summary.truncated_by_code)
    tier_counts = rule_cov["criticality_counts"]
    rule_counts = rule_cov["rule_counts"]
    ts_str = format_report_utc(generated_at)

    fw_label = firmware_name or str(summary.firmware_provenance.get("filename") or "") or "—"
    a2l_label = a2l_name or (
        Path(str(a2l_data["path"])).name
        if isinstance(a2l_data, Mapping) and a2l_data.get("path")
        else "—"
    )
    mac_label = mac_name or "—"

    sym_lookup: dict[str, Mapping[str, Any]] = {}
    for src_seq in (a2l_records or (), (a2l_data.get("tags") or ()) if isinstance(a2l_data, Mapping) else ()):
        for tag in src_seq:
            if isinstance(tag, Mapping):
                nm = str(tag.get("name") or "").strip()
                if nm and nm not in sym_lookup:
                    sym_lookup[nm] = tag

    # Partition clusters strictly by P0 / P1 / P2 / P3 (never expand P3 into 500 cards!)
    p0_cl: list[ActionableCluster] = []
    p1_cl: list[ActionableCluster] = []
    p2_cl: list[ActionableCluster] = []
    p3_cl: list[ActionableCluster] = []
    for cl in summary.island_clusters:
        tier = cl.criticality or resolve_rule(cl.code, cl.severity).criticality
        if tier == "P0":
            p0_cl.append(cl)
        elif tier == "P1":
            p1_cl.append(cl)
        elif tier == "P2":
            p2_cl.append(cl)
        else:
            p3_cl.append(cl)

    verdict = summary.overall_verdict if summary.overall_verdict in ("BLOCK", "WARN", "PASS") else "PASS"
    stamp_txt = (
        "DO NOT FLASH · BLOCKED"
        if verdict == "BLOCK"
        else ("REVIEW REQUIRED" if verdict == "WARN" else "READY · ALL CHECKS PASSED")
    )
    hero_title = (
        f"{len(p0_cl)} Release Blocker(s) (P0) Must Be Fixed Before Flashing"
        if p0_cl
        else (
            f"0 Blockers · {len(p1_cl) + len(p2_cl)} Item(s) to Review"
            if (p1_cl or p2_cl)
            else f"All {rule_cov['total_rules']} Verification Rules Passed"
        )
    )
    p3_raw = tier_counts["P3"]
    hero_sub = (
        "Prioritized into P0 / P1 / P2 root causes with Side-by-Side VS cards and delimited memory blocks. "
        + (f"{p3_raw:,} benign P3 notices (aliases/subviews) rolled out of your queue." if p3_raw else "Zero P3 informational notices.")
    )

    nav_html = (
        '<nav class="step-nav" aria-label="Guided Audit Steps">'
        '<a href="#step-1"><span class="step-num">1</span>Decision</a>'
        f'<a href="#step-2"><span class="step-num">2</span>Action Queue ({len(p0_cl)} P0 &middot; {len(p1_cl)} P1 &middot; {len(p2_cl)} P2)</a>'
        f'<a href="#step-3"><span class="step-num">3</span>Coverage &amp; Map ({rule_cov["total_rules"]} Rules)</a>'
        '<a href="#step-4"><span class="step-num">4</span>Quick Guide</a>'
        "</nav>"
    )

    # 5-Domain Health Strip
    dom_labels = {
        "FIRMWARE": "1. Firmware (S19/HEX)",
        "A2L_STRUCTURE": "2. A2L Structure",
        "A2L_OVERLAPS": "3. Memory Overlaps",
        "CROSS_FORENSICS": "4. Cross-Forensics",
        "CAL_SANITY": "5. Cal Sanity",
    }
    dom_cards: list[str] = []
    for g in summary.gates:
        g_tone = "err" if g.status == "BLOCK" else ("warn" if g.status == "WARN" else "ok")
        g_lbl = "BLOCK" if g.status == "BLOCK" else ("REVIEW" if g.status == "WARN" else "PASS")
        dom_cards.append(
            '<div class="dom-pill">'
            f'<div class="dom-top"><span class="dom-name">{escape_html(dom_labels.get(g.domain, g.domain))}</span>'
            f'{render_pill(g_lbl, g_tone)}</div>'
            f'<div class="dom-sub">E:{g.errors} &middot; W:{g.warnings} &middot; I:{g.infos}'
            + (f" &middot; trunc:{g.truncated}" if g.truncated else "")
            + "</div></div>"
        )

    total_trunc = sum(summary.truncated_by_severity.values())
    trunc_note = (
        f"Exact untruncated counts preserved ({summary.truncated_by_severity.get('ERROR', 0)} ERROR omitted; {total_trunc:,} total capped from raw appendix)."
        if total_trunc
        else "Exact untruncated counts preserved (0 findings omitted)."
    )

    passed_pill = render_pill(f"{rule_cov['passed_rules']} Passed (0 hits)", "ok")
    trig_pill = render_pill(
        f"{rule_cov['triggered_rules']} Triggered",
        "err" if rule_cov["triggered_rules"] else "ok",
    )

    step1_html = (
        '<section id="step-1">'
        '<div class="step-kicker">Step 1 of 4 &middot; Start Here</div>'
        '<div class="step-hd"><h2>Release Decision &amp; Criticality Summary</h2>'
        '<span class="step-hint">Click any tier card to jump directly &middot; Click any <code>P0 · OVL-001</code> tag to jump to Quick Guide</span></div>'
        f'<div class="verdict-hero h-{verdict}">'
        '<div class="vh-top">'
        f'<div><div class="vh-stamp s-{verdict}">{escape_html(stamp_txt)}</div>'
        f'<h1 class="vh-title">{escape_html(hero_title)}</h1>'
        f'<p class="vh-sub">{escape_html(hero_sub)}</p></div>'
        '<div class="vh-meta">'
        f'<div><strong>Firmware:</strong> {escape_html(fw_label)}</div>'
        f'<div><strong>A2L:</strong> {escape_html(a2l_label)}</div>'
        f'<div><strong>MAC:</strong> {escape_html(mac_label)}</div>'
        f'<div><strong>Live S19 Proofs:</strong> {"Active" if summary.firmware_provenance.get("has_live_bytes") else "A2L-only"} &middot; {escape_html(ts_str)}</div>'
        "</div></div>"
        '<div class="tier-grid">'
        f'<a class="tier-card p0" href="#queue-p0"><div class="tc-k">P0 &middot; Blocker</div><div class="tc-v">{len(p0_cl)}</div><div class="tc-d">{tier_counts["P0"]:,} raw hit(s) &middot; Fix immediately</div></a>'
        f'<a class="tier-card p1" href="#queue-p1"><div class="tc-k">P1 &middot; High</div><div class="tc-v">{len(p1_cl)}</div><div class="tc-d">{tier_counts["P1"]:,} raw hit(s) &middot; Verify or waive</div></a>'
        f'<a class="tier-card p2" href="#queue-p2"><div class="tc-k">P2 &middot; Medium</div><div class="tc-v">{len(p2_cl)}</div><div class="tc-d">{tier_counts["P2"]:,} raw hit(s) &middot; A2L hygiene</div></a>'
        f'<a class="tier-card p3" href="#queue-p3"><div class="tc-k">P3 &middot; Info (Rolled Up)</div><div class="tc-v">{p3_raw:,}</div><div class="tc-d">Benign aliases/subviews &middot; 0 flash risk</div></a>'
        "</div>"
        '<div class="guarantee">'
        f'<div><strong>Completeness Guarantee:</strong> Checked <strong>{rule_cov["total_rules"]} rules</strong> across 5 domains &rarr; '
        f"{passed_pill} {trig_pill} &middot; "
        f'{escape_html(trunc_note)}</div>'
        f'<a href="#step-3">Verify full {rule_cov["total_rules"]}-rule matrix &rarr;</a>'
        "</div>"
        f'<div class="dom-grid">{"".join(dom_cards)}</div>'
        "</div></section>"
    )

    # Step 2: Prioritized Action Queue (Side-by-Side VS + Delimited Memory Blocks + P3 Rollup)
    p0_html = "".join(
        _render_cluster_card_html(c, sym_lookup, open_by_default=True)
        for c in p0_cl[:MAX_HTML_CLUSTERS_PER_TIER]
    ) or render_callout("No P0 Blockers", "Zero release-blocking defects found.", tone="ok")
    p1_html = "".join(
        _render_cluster_card_html(c, sym_lookup, open_by_default=False)
        for c in p1_cl[:MAX_HTML_CLUSTERS_PER_TIER]
    ) or '<p class="muted">Zero P1 high-priority items.</p>'
    p2_html = "".join(
        _render_cluster_card_html(c, sym_lookup, open_by_default=False)
        for c in p2_cl[:MAX_HTML_CLUSTERS_PER_TIER]
    ) or '<p class="muted">Zero P2 hygiene items.</p>'

    p3_rule_tags = sorted({resolve_rule(c.code, c.severity).rule_id for c in p3_cl})
    p3_badges = " ".join(_rule_badge_html(rid) for rid in p3_rule_tags) if p3_rule_tags else _rule_badge_html("OVL-005")
    step2_html = (
        '<section id="step-2">'
        '<div class="step-kicker">Step 2 of 4 &middot; Side-by-Side Comparison</div>'
        '<div class="step-hd"><h2>Prioritized Action Queue</h2>'
        '<span class="step-hint">Left = Declared / Symbol A &middot; Right = Adjacent Peer / Live S19 &middot; Delimited blocks mark exact byte boundaries</span></div>'
        f'<div id="queue-p0"><div class="qbar p0"><div><div class="qbar-title">P0 &mdash; Release Blockers ({len(p0_cl)} root cause(s))</div>'
        '<div class="qbar-sub">Must reach 0 before flashing. VS comparison and delimited memory blocks shown inline.</div></div>'
        f'{render_pill("FIX FIRST", "err")}</div>{p0_html}</div>'
        f'<div id="queue-p1"><div class="qbar p1"><div><div class="qbar-title">P1 &mdash; High Priority Verification ({len(p1_cl)} item(s))</div>'
        '<div class="qbar-sub">Live calibration anomalies or unmapped symbols. Click any card to compare side-by-side.</div></div>'
        f'{render_pill("REVIEW / WAIVE", "warn")}</div>{p1_html}</div>'
        f'<div id="queue-p2"><div class="qbar p2"><div><div class="qbar-title">P2 &mdash; Medium Hygiene ({len(p2_cl)} item(s))</div>'
        '<div class="qbar-sub">Static A2L cleanliness notices (alignment, limit bounds).</div></div>'
        f'{render_pill("TRACK", "neutral")}</div>{p2_html}</div>'
        '<div id="queue-p3" class="p3-rollup">'
        f'<div><strong class="sym">P3 &mdash; Informational Notices Rolled Up ({p3_raw:,} exact occurrences)</strong>'
        f'<div class="muted" style="font-size:12px">Benign patterns ({p3_badges}) rolled out of your action queue (0 flash risk).</div></div>'
        '<a href="#rule-OVL-005" class="mono">Consult P3 rules in Quick Guide &rarr;</a>'
        "</div></section>"
    )

    # Step 3: Memory Location Map & Complete 33-Rule Coverage Matrix (zero-JS CSS filter!)
    atlas_cards: list[str] = []
    for z in summary.segments_atlas:
        ze, zw, zi = int(z.get("errors", 0)), int(z.get("warnings", 0)), int(z.get("infos", 0))
        z_cls = "p0" if ze > 0 else ("p1" if zw > 0 else ("p3" if zi > 0 else ""))
        rng = (
            f"{_fmt_addr(z.get('base'))}..{_fmt_addr(z.get('end'))}"
            if isinstance(z.get("base"), int) and isinstance(z.get("end"), int)
            else "Global definitions"
        )
        atlas_cards.append(
            f'<div class="atlas-seg {z_cls}">'
            f'<div class="atlas-seg-name">{escape_html(str(z.get("name") or "?"))}</div>'
            f'<div class="atlas-seg-rng">{escape_html(rng)}</div>'
            f'<div>{render_pill(f"{ze} E", "err" if ze else "ok")} '
            f'{render_pill(f"{zw} W", "warn" if zw else "neutral")} '
            f'{render_pill(f"{zi} I", "info" if zi else "neutral")}</div></div>'
        )
    atlas_html = (
        '<div class="atlas-bar">' + "".join(atlas_cards) + "</div>"
        if atlas_cards
        else '<p class="muted">No memory segments declared.</p>'
    )

    cov_rows: list[str] = []
    for r in sorted(RULE_CATALOG, key=lambda x: (_TIER_ORDER[x.criticality], x.rule_id)):
        rc = rule_counts[r.rule_id]
        hit = rc["raw"] > 0
        st_tone = "err" if (hit and r.criticality == "P0") else ("warn" if (hit and r.criticality in ("P1", "P2")) else ("info" if hit else "ok"))
        st_lbl = "BLOCK" if (hit and r.criticality == "P0") else ("REVIEW" if (hit and r.criticality in ("P1", "P2")) else ("INFO" if hit else "PASS"))
        status_tok = "triggered" if hit else "passed"
        cov_rows.append(
            f'<tr data-status="{status_tok}">'
            f"<td>{_rule_badge_html(r.rule_id)}</td>"
            f'<td class="sym">{escape_html(r.title)}</td>'
            f'<td class="mono muted">{escape_html(r.domain)}</td>'
            f"<td>{render_pill(st_lbl, st_tone)}</td>"
            f'<td class="num mono">{rc["raw"]:,}</td>'
            f'<td class="num mono">{rc["emitted"]:,}</td>'
            f'<td class="num mono">{rc["truncated"]:,}</td>'
            "</tr>"
        )
    cov_tbl = (
        '<div class="table-wrap"><table class="data"><thead><tr>'
        '<th>Rule ID</th><th>Check Name</th><th>Domain</th><th>Verdict</th>'
        '<th class="num">Exact Raw</th><th class="num">Emitted</th><th class="num">Truncated</th>'
        f'</tr></thead><tbody>{"".join(cov_rows)}</tbody></table></div>'
    )
    cov_css, cov_filtered = render_status_filter(
        group_id="coverage",
        options=[
            FilterOption("triggered", "Triggered Rules", count=rule_cov["triggered_rules"], default=True, match_statuses=("triggered",)),
            FilterOption("all", f"All {rule_cov['total_rules']} Rules", count=rule_cov["total_rules"]),
            FilterOption("passed", "Passed Only", count=rule_cov["passed_rules"], match_statuses=("passed",)),
        ],
        items_html=cov_tbl,
        label="Rule Matrix",
    )
    step3_html = (
        '<section id="step-3">'
        '<div class="step-kicker">Step 3 of 4 &middot; Nothing Missed</div>'
        f'<div class="step-hd"><h2>Memory Location Map &amp; Complete {rule_cov["total_rules"]}-Rule Coverage Matrix</h2>'
        '<span class="step-hint">Confirms every check ran with exact untruncated counts &amp; truncation deltas</span></div>'
        f"{atlas_html}{cov_filtered}</section>"
    )

    # Step 4: Compact Criticality Quick Guide + Native <details> Deploy Button (Zero-JS!)
    qk_cards = "".join(
        f'<div class="qk-card {t.lower()}"><div class="qk-lbl">{escape_html(CRITICALITY_META[t]["label"])}</div>'
        f'<div class="qk-txt">{escape_html(CRITICALITY_META[t]["short"])}</div></div>'
        for t in CRITICALITY_ORDER
    )
    qr_items: list[str] = []
    tier_rule_counts = {t: sum(1 for r in RULE_CATALOG if r.criticality == t) for t in CRITICALITY_ORDER}
    for r in sorted(RULE_CATALOG, key=lambda x: (_TIER_ORDER[x.criticality], x.rule_id)):
        rc = rule_counts[r.rule_id]
        cls = r.criticality.lower()
        hit_pill = (
            render_pill(f"{rc['raw']:,} hit", "err" if r.criticality == "P0" else ("warn" if r.criticality in ("P1", "P2") else "info"))
            if rc["raw"] > 0
            else render_pill("PASS", "ok")
        )
        qr_items.append(
            f'<details class="qr-item" id="rule-{escape_html(r.rule_id)}" data-status="{cls}">'
            "<summary>"
            '<div style="display:flex;flex-wrap:wrap;align-items:center;gap:8px;flex:1 1 380px">'
            f'<span class="rule-static {cls}"><span class="rb-t">{escape_html(r.criticality)}</span><span class="rb-i">{escape_html(r.rule_id)}</span></span>'
            f'<strong class="sym">{escape_html(r.title)}</strong>'
            f'<span class="muted" style="font-size:12px">{escape_html(r.quick)}</span>'
            "</div>"
            f'<div style="display:flex;align-items:center;gap:7px">{hit_pill}<span class="deploy-btn">Details &#9662;</span></div>'
            "</summary>"
            '<div class="qr-detail">'
            '<div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:6px;font-size:11.5px" class="muted">'
            f'<span>Codes: <code>{escape_html(", ".join(r.codes))}</code> &middot; Domain: <code>{escape_html(r.domain)}</code></span>'
            '<a href="#step-2" class="mono">&uarr; Back to Action Queue</a></div>'
            '<div class="qr-grid">'
            f'<div><div class="qr-lbl">What it means</div><div>{escape_html(r.meaning)}</div></div>'
            f'<div><div class="qr-lbl">ECU / Calibration Risk</div><div>{escape_html(r.risk)}</div></div>'
            f'<div><div class="qr-lbl">How to Resolve</div><div>{escape_html(r.action)}</div></div>'
            "</div></div></details>"
        )
    qr_list_html = '<div class="qr-list">' + "".join(qr_items) + "</div>"
    guide_css, guide_filtered = render_status_filter(
        group_id="guide",
        options=[
            FilterOption("all", "All Rules", count=len(RULE_CATALOG), default=True),
            FilterOption("p0", "P0 Blocker", count=tier_rule_counts["P0"], match_statuses=("p0",)),
            FilterOption("p1", "P1 High", count=tier_rule_counts["P1"], match_statuses=("p1",)),
            FilterOption("p2", "P2 Medium", count=tier_rule_counts["P2"], match_statuses=("p2",)),
            FilterOption("p3", "P3 Info", count=tier_rule_counts["P3"], match_statuses=("p3",)),
        ],
        items_html=qr_list_html,
        label="Criticality Tier",
    )
    step4_html = (
        '<section id="step-4">'
        '<div class="step-kicker">Step 4 of 4 &middot; Quick Reference</div>'
        f'<div class="step-hd"><h2>Criticality Quick Guide &amp; Error Index ({len(RULE_CATALOG)} Rules)</h2>'
        '<span class="step-hint">One-line index by default &middot; Click <code>Details &#9662;</code> on any rule to deploy full meaning, ECU risk &amp; fix</span></div>'
        f'<div class="qk-grid">{qk_cards}</div>'
        f"{guide_filtered}</section>"
    )

    footer_html = render_footer(
        [
            f"s19_app v{__version__}",
            f"Audit schema v{summary.schema_version} · {len(RULE_CATALOG)}-Rule Criticality Map (P0–P3)",
            f"Generated {ts_str}",
            "Offline self-contained HTML (zero scripts, zero CDN)",
        ]
    )

    body = "\n".join([nav_html, step1_html, step2_html, step3_html, step4_html, footer_html])
    return render_html_document(
        title=f"Integrity Audit Guided Triage — {verdict}",
        body_html=body,
        extra_css="\n".join([_GUIDED_CSS, cov_css, guide_css]),
        light_default=light_default,
    )


def render_integrity_audit_json(
    report: Any,
    *,
    a2l_data: Optional[Mapping[str, Any]] = None,
    a2l_records: Optional[Sequence[Mapping[str, Any]]] = None,
    loaded_file: Any = None,
    firmware_name: str = "",
    a2l_name: str = "",
    mac_name: str = "",
    generated_at: Optional[datetime] = None,
) -> str:
    """Serialize an Integrity Audit v2 report to strict RFC 8259 JSON (``allow_nan=False``)."""
    summary, issues = ensure_audit_summary(
        report,
        a2l_data=a2l_data,
        a2l_records=a2l_records,
        loaded_file=loaded_file,
        firmware_name=firmware_name,
    )
    cov = getattr(report, "coverage", None)
    payload: dict[str, Any] = {
        "schema_version": summary.schema_version,
        "tool": "s19_app",
        "tool_version": __version__,
        "generated_utc": format_report_utc(generated_at),
        "artifacts": {
            "firmware": firmware_name or str(summary.firmware_provenance.get("filename") or ""),
            "a2l": a2l_name or (
                Path(str(a2l_data["path"])).name
                if isinstance(a2l_data, Mapping) and a2l_data.get("path")
                else ""
            ),
            "mac": mac_name,
        },
        "coverage": (
            {
                "mac_total": cov.mac_total,
                "mac_in_s19": cov.mac_in_s19,
                "mac_in_s19_pct": round(cov.mac_in_s19_pct(), 2),
                "a2l_total": cov.a2l_total,
                "a2l_in_s19": cov.a2l_in_s19,
                "a2l_in_s19_pct": round(cov.a2l_in_s19_pct(), 2),
                "a2l_mac_intersection": cov.a2l_mac_intersection,
                "a2l_mac_address_matches": cov.a2l_mac_address_matches,
                "a2l_mac_match_pct": round(cov.a2l_mac_match_pct(), 2),
            }
            if cov is not None
            else {}
        ),
        "audit_summary": summary.to_dict(),
        "findings": [
            {
                "rule_id": resolve_rule(i.code, _norm_sev(i.severity)).rule_id,
                "criticality": resolve_rule(i.code, _norm_sev(i.severity)).criticality,
                "code": i.code,
                "severity": _norm_sev(i.severity),
                "domain": classify_issue_domain(i),
                "artifact": i.artifact,
                "symbol": i.symbol,
                "address": i.address,
                "line_number": i.line_number,
                "message": i.message,
                "related_artifacts": list(i.related_artifacts),
                "details": dict(i.details),
            }
            for i in issues
        ],
    }
    return json.dumps(payload, indent=2, allow_nan=False) + "\n"


def write_integrity_audit_md_atomic(
    report: Any,
    dest_dir: Path,
    clock: Callable[[], datetime],
    *,
    a2l_data: Optional[Mapping[str, Any]] = None,
    a2l_records: Optional[Sequence[Mapping[str, Any]]] = None,
    loaded_file: Any = None,
    firmware_name: str = "",
    a2l_name: str = "",
    mac_name: str = "",
) -> Path:
    """Atomically write an Integrity Audit v2 Markdown report into ``dest_dir``."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    generated_at = clock()
    filename = _next_report_filename(
        dest_dir, generated_at, ".md", INTEGRITY_AUDIT_REPORT_STEM
    )
    target = dest_dir / filename
    text = render_integrity_audit_md(
        report,
        a2l_data=a2l_data,
        a2l_records=a2l_records,
        loaded_file=loaded_file,
        firmware_name=firmware_name,
        a2l_name=a2l_name,
        mac_name=mac_name,
        generated_at=generated_at,
    )
    _write_report_atomic(target, text.replace("\r\n", "\n"))
    return target


def write_integrity_audit_html_atomic(
    report: Any,
    dest_dir: Path,
    clock: Callable[[], datetime],
    *,
    a2l_data: Optional[Mapping[str, Any]] = None,
    a2l_records: Optional[Sequence[Mapping[str, Any]]] = None,
    loaded_file: Any = None,
    firmware_name: str = "",
    a2l_name: str = "",
    mac_name: str = "",
    light_default: bool = False,
) -> Path:
    """Atomically write an Integrity Audit v2 HTML report into ``dest_dir``."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    generated_at = clock()
    filename = _next_report_filename(
        dest_dir, generated_at, ".html", INTEGRITY_AUDIT_REPORT_STEM
    )
    target = dest_dir / filename
    text = render_integrity_audit_html(
        report,
        a2l_data=a2l_data,
        a2l_records=a2l_records,
        loaded_file=loaded_file,
        firmware_name=firmware_name,
        a2l_name=a2l_name,
        mac_name=mac_name,
        generated_at=generated_at,
        light_default=light_default,
    )
    _write_report_atomic(target, text.replace("\r\n", "\n"))
    return target


__all__ = [
    "INTEGRITY_AUDIT_HTML_REGEX",
    "INTEGRITY_AUDIT_MD_REGEX",
    "INTEGRITY_AUDIT_REPORT_STEM",
    "ensure_audit_summary",
    "render_integrity_audit_html",
    "render_integrity_audit_json",
    "render_integrity_audit_md",
    "write_integrity_audit_html_atomic",
    "write_integrity_audit_md_atomic",
]
