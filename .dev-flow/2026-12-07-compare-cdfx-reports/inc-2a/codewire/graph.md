# Code-Wire Graph — INC 2a Headless MAC Compare & Reports

Batch `2026-12-07-compare-cdfx-reports`, increment 2a.

## Nodes

compare_mac_files
req: R-MAC-CMP.1, R-MAC-CMP.2, R-MAC-CMP.3, R-MAC-CMP.4, R-MAC-CMP.5
in: Path raw_path_a; Path raw_path_b; Optional[Path] base_dir; Optional[Sequence] a2l_tags; Optional[Sequence] image_ranges
out: MacCompareResult result
func: resolves two distinct `.mac` paths, parses both via frozen `parse_mac_file`, detects duplicates/aliases/parse errors, cross-checks optional A2L tags and sorted range index, and returns triage-ordered rows or refused diagnostics.
module: s19_app/tui/services/mac_compare_service.py
examples: (R-MAC-CMP.1/1) 6-class fixture → exact counts and non-decreasing rank order
examples: (R-MAC-CMP.5/1) same file `mac_a == mac_b` → `refused=True` with diagnostic

format_signed_hex_offset
req: R-MAC-CMP.2
in: Optional[int] offset
out: str formatted
func: formats signed byte delta as `+0x...`, `-0x...`, `0`, or `-`.
module: s19_app/tui/services/mac_compare_service.py
examples: (R-MAC-CMP.2/1) `0x40` → `"+0x40"`, `-0x20` → `"-0x20"`

generate_mac_diff_report
req: R-MAC-CMP.6, R-MAC-CMP.7, R-MAC-CMP.8
in: MacCompareResult comparison; Optional[Path] project_dir; Optional[str] dest_input
out: ArtifactReportOutcome outcome
func: validates destination and non-refused result, escapes all file-derived values via `md_safe`/`md_code`, writes complete Markdown atomically with `-01..-99` non-overwrite suffix.
module: s19_app/tui/services/artifact_diff_report_service.py
examples: (R-MAC-CMP.6/1) 220 rows written twice → base + `-01` files both complete

generate_mac_diff_report_html
req: R-MAC-CMP.6, R-MAC-CMP.7, R-MAC-CMP.8
in: MacCompareResult comparison; Optional[Path] project_dir; Optional[str] dest_input
out: ArtifactReportOutcome outcome
func: writes self-contained Calm Dark HTML with `html.escape`, zero `<script>` tags, zero external URLs, atomic non-overwriting file.
module: s19_app/tui/services/artifact_diff_report_service.py
examples: (R-MAC-CMP.8/1) `<script>` in MAC line → HTML-escaped literal

list_mac_diff_reports
req: R-MAC-CMP.6
in: Path directory
out: List[Path] paths
func: returns `*-mac-diff-report.md` files sorted newest-first with `-NN` suffix ordering.
module: s19_app/tui/services/artifact_diff_report_service.py
examples: (R-MAC-CMP.6/1) same-second base + `-01` → `[-01, base]`

## Edges

generate_mac_diff_report ──▶ format_signed_hex_offset
generate_mac_diff_report_html ──▶ format_signed_hex_offset
