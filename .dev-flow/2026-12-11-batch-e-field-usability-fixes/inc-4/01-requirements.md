# Batch E Increment 4 (`inc-4`) — Requirements (US-BE-4)

- **Batch:** `2026-12-11-batch-e-field-usability-fixes`
- **Increment:** `inc-4`
- **Story:** `US-BE-4`
- **US-BE-4:** As an engineer auditing ECU images with checks, I want a standalone Check Report (Markdown + self-contained HTML triggered from Check Editor's `Report` button) and enriched on-screen Check Editor Validate details showing full A2L `Definition` metadata (description, section/kind, datatype, byte order, conversion formula, unit, limits, bit mask) and Expected vs Actual decoded across **Hex, Raw Dec, Physical, and UTF-8/ASCII**.
- **Target runtime source files (4/4):**
  1. `s19_app/tui/services/check_report_service.py` *(new pure headless service — zero Textual imports)*
  2. `s19_app/tui/screens_directionb/check_editor.py`
  3. `s19_app/tui/app/checks_diff.py`
  4. `s19_app/tui/window_help.py`

## Requirements (Strict EARS — ISO/IEC/IEEE 29148)

| Id | US | Form | Requirement | Negative control (mutant) |
|---|---|---|---|---|
| R-BE.10 | US-BE-4 | Ubiquitous | The system shall provide a pure headless `check_report_service` (`build_a2l_lookup_index`, `resolve_a2l_meta`, `decode_bytes_multi_base`, `format_check_detail_lines`, `generate_check_report_md`, `generate_check_report_html`, `write_check_report`) that resolves A2L `Definition` metadata (symbol, tag description/`long_identifier`, compu description, section, kind, datatype, byte order, conversion formula, unit, limits, bit mask) by exact symbol or full-span `[addr, addr + length)` address overlap and decodes Expected and Actual byte sequences across **Hex**, **Raw Dec**, **Physical** (with unit/enum via `a2l_definition`), and C-17-scrubbed **UTF-8/ASCII**, escaping all file-derived strings via `md_safe` (Markdown) and `html.escape(..., quote=True)` (HTML) with zero `<script>` tags, zero external resources, no-silent-overwrite `-01..-99` filenames, and zero mutation of memory maps. | Omit A2L metadata lookup, omit Hex/Raw Dec/Physical/UTF-8 decoding, omit `md_safe`/`html.escape` escaping, allow overwrite of existing same-second report, or import Textual in `check_report_service.py`. |
| R-BE.11 | US-BE-4 | Event-driven | When the operator clicks `Validate` (`#check_validate_button`) or `Report` (`#check_report_button`, non-filled `patch-chip` after `Write .chk.json`, documented in `WINDOW_HELP_SECTIONS["check_editor"]["steps"]`) in `CheckEditorPanel`, the system shall preserve the canonical 1-row-per-entry `#check_results` verdicts and render A2L metadata plus 4-base Expected vs Actual details in `#check_results_detail` (cleared on `clear_check_results()`); on `Report`, it shall write paired Markdown and HTML Check Reports into `<project_dir>/reports/` (active project) or `<workarea>/reports/` (no project), emit a metadata-only audit log line via `_log_report_event` (never raw bytes), and paint the written paths inline on `#check_status` while preserving the no-apply doctrine (0 apply actions, image never modified). | Omit `#check_report_button` or `report_doc` routing, omit `#check_results_detail` rendering/clearing, break canonical `#check_results` verdict rows, skip `window_help.py` `Report —` entry, or mutate image bytes during `Report`. |
