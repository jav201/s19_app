# Code-Wire Graph — INC 7a Unified Reports Hub Service

Batch `2026-12-07-compare-cdfx-reports`, increment 7a.

## Nodes

build_report_catalog
req: R-RPT-HUB.1
in: ReportSessionSnapshot snapshot
out: Tuple[ReportCatalogEntry, ...] catalog
func: inspects live session snapshot and returns 7 deterministic `ReportCatalogEntry` items (`project`, `before_after`, `ab_diff`, `mac_diff`, `a2l_diff`, `cdfx_import`, `flow_run`) with availability flags, format flags, and explicit human reasons.
module: s19_app/tui/services/report_hub_service.py
examples: (R-RPT-HUB.1/1) empty snapshot → 0/7 available, all reasons non-empty

generate_selected_reports
req: R-RPT-HUB.2, R-RPT-HUB.3, R-RPT-HUB.4, R-RPT-HUB.6, R-RPT-HUB.7
in: ReportSessionSnapshot snapshot; Sequence[str] report_ids; str fmt = "both"; Optional[str] dest_input = None; Optional[Mapping[str, Callable]] writers = None
out: BatchReportOutcome outcome
func: validates selection, format in `{"md", "html", "both"}`, and destination; skips unavailable/unknown IDs with reasons; invokes per-report MD/HTML writers with per-item exception isolation; returns all written paths and per-item outcomes.
module: s19_app/tui/services/report_hub_service.py
examples: (R-RPT-HUB.2/1) `fmt="md"` writes only `.md` files; `fmt="both"` writes `.md` and `.html`

collect_recent_reports
req: R-RPT-HUB.5, R-RPT-HUB.7
in: Optional[Path] directory; int limit = 50
out: Tuple[Path, ...] paths
func: scans regular non-symlink `.md` and `.html` report files in `directory` sorted newest-first by filename timestamp/mtime.
module: s19_app/tui/services/report_hub_service.py
examples: (R-RPT-HUB.5/1) excludes symlinks, returns newest-first

## Edges

generate_selected_reports ──▶ build_report_catalog
generate_selected_reports ──▶ collect_recent_reports
