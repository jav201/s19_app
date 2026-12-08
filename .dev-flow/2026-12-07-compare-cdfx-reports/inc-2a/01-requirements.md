# INC 2a — Headless MAC Compare Service & MD/HTML Reports (Wave 1.1): Requirements (E1)

Batch `2026-12-07-compare-cdfx-reports`, increment 2a. Canon module: **S14** (`REQUIREMENTS.md`). Plan: `../PLAN.md`. Interfaces: `../interfaces.md`.

## User Stories

### US-CMP-02 — Headless MAC file comparison & detailed reporting
As an ECU calibration engineer, I want to compare two `.mac` symbol-address files for moved, added, removed, alias-changed, and malformed entries and export detailed Markdown and self-contained HTML reports, so I can audit symbol layout changes between builds.

## Scope & Slice

- **Source files (2 / 4 max):**
  - `s19_app/tui/services/mac_compare_service.py` (`compare_mac_files`, `format_signed_hex_offset`, `MacCompareResult`, `MacDiffRow`, `MacFileRef`)
  - `s19_app/tui/services/artifact_diff_report_service.py` (`generate_mac_diff_report`, `generate_mac_diff_report_html`, `list_mac_diff_reports`, `ArtifactReportOutcome`)
- **Out of scope:** Frozen `s19_app/tui/mac.py` (consumed read-only); TUI panel (`inc-2b`).

## Requirements

| Id | Form | Requirement | Numeric pass threshold | Negative control planned for E4 | US |
|---|---|---|---|---|---|
| R-MAC-CMP.1 | When | When the system compares two `.mac` files, the system shall classify every parsed entry and parse diagnostic into `parse_error`, `moved`, `alias_changed`, `removed`, `added`, or `unchanged` and order rows deterministically by triage risk. | 6/6 status classes exact, ranks strictly non-decreasing in `MAC_STATUS_ORDER` | Reverse sort order in `compare_mac_files` → rank order check fails → RED | US-CMP-02 |
| R-MAC-CMP.2 | When | When a tag appears in both `.mac` files at different addresses, the system shall compute the signed byte offset `addr_b - addr_a` and format positive deltas with `+0x`, negative deltas with `-0x`, and zero as `0`. | 3/3 (+0x40, -0x20, 0) | Flip `addr_b - addr_a` to `addr_a - addr_b` → offset assertions fail → RED | US-CMP-02 |
| R-MAC-CMP.3 | If | If a single `.mac` file declares the same tag name more than once, then the system shall record the duplicate tag names in `duplicate_names` and emit a comparison diagnostic naming them. | 2/2 (`duplicate_names` tuple + diagnostic note) | Drop `if dups_a:` diagnostic append → duplicate diagnostic assertion fails → RED | US-CMP-02 |
| R-MAC-CMP.4 | When | When optional A2L tag definitions or firmware memory ranges are supplied to MAC comparison, the system shall annotate each diff row with A2L address-mismatch notes and binary-searched memory membership flags. | 4/4 (`in_a2l`, `a2l_addr`, `in_mem_a`, `in_mem_b`, mismatch note) | Skip `address_in_sorted_ranges` check → `in_mem_a`/`in_mem_b` wrong → RED | US-CMP-02 |
| R-MAC-CMP.5 | If | If either `.mac` path is missing, both paths resolve to the same file, or the parser raises an exception, then the system shall return a refused `MacCompareResult` carrying explicit diagnostics without raising. | 3/3 (missing, same-file, parser exception) | Remove `path_a.resolve() == path_b.resolve()` guard → same-file compare not refused → RED | US-CMP-02 |
| R-MAC-CMP.6 | When | When the system generates a MAC diff report in Markdown or self-contained HTML, the system shall write all rows without truncation into an atomic non-overwriting file with `-01..-99` collision suffixes and list Markdown reports newest-first. | 4/4 (all 220 rows present, `-01` collision suffix, newest-first listing, zero `<script>` / external URLs in HTML) | Replace `_next_report_filename` collision loop to return base name → second report overwrites first → RED | US-CMP-02 |
| R-MAC-CMP.7 | If | If no project is active and the report destination is empty or not an existing directory, or if the MAC comparison result is refused, then the system shall refuse report generation and write no file. | 4/4 (empty dest, missing dest, refused MD, refused HTML) | Drop `if comparison.refused:` guard → refused comparison writes report → RED | US-CMP-02 |
| R-MAC-CMP.8 | If | If a `.mac` file contains HTML tags, Markdown table pipes, links, or fenced backticks, then the system shall escape every file-derived string in both Markdown and HTML reports so hostile content renders inert. | 3/3 (escaped `<script>` in HTML, escaped pipes/backticks in MD) | Replace `html.escape` in `_esc` with `str(value)` → raw `<script>` appears in HTML → RED | US-CMP-02 |
