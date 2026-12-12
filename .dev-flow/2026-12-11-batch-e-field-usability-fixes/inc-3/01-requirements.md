# Batch E Increment 3a (`inc-3`) — Requirements (US-BE-3a)

- **Batch:** `2026-12-11-batch-e-field-usability-fixes`
- **Increment:** `inc-3` (3a — split from original Inc 3 per E3 BLOCKER #1 so both halves stay strictly `<= 4` runtime source files with `window_help.py`)
- **Story:** `US-BE-3a`
- **US-BE-3a:** As an engineer loading `.json` patch sets in Patch Editor, I want relative `patches/`/`checks/`/`library/`/`temp/` and bare workspace/project filenames resolved symlink-safely (fail-closed on symlink/traversal without clobbering the active document), dropdown selections mirrored silently into `#patch_doc_path_input`, and empty-path / home-refusal errors painted inline in `#patch_doc_issues` / `#patch_doc_empty_state`.
- **Target runtime source files (2/4):**
  1. `s19_app/tui/app/reports.py`
  2. `s19_app/tui/app/patch.py`

## Requirements (Strict EARS — ISO/IEC/IEEE 29148)

| Id | US | Form | Requirement | Negative control (mutant) |
|---|---|---|---|---|
| R-BE.8a | US-BE-3a | Event-driven | When the operator loads a change file by typing a home-relative path (`patches/<name>`, `checks/<name>`, `library/<name>`, `temp/<name>`, with optional quotes, `./`, backslash, or case variation) or a bare filename that exists in active project/workarea change homes (`checks/`, `patches/`, `library/`, `temp/`) into `#patch_doc_path_input`, the system shall resolve it to an unresolved workspace `Path` via the symlink-safe `_resolve_change_input_path` guard (failing closed on symlink/reparse/traversal/non-regular file without replacing the current document or hiding active controls, and leaving non-existent bare filenames for `base_dir` fallback); when picking from `#patch_doc_file_select`, the system shall mirror the chosen listed path into `#patch_doc_path_input` without marking dirty; on empty-path Load (clean or dirty-guard accept) or fail-closed home refusal, the system shall paint the hint/refusal inline via `panel.refresh_issues(...)` without subsequent clobbering. | Bypass `_resolve_change_input_path` so `patches/cal.json` fails with `MF-PATH-UNRESOLVED`, fall open on `"patches/evil.json"` or symlinked bare filename, allow line 357 `panel.refresh_issues(service.issue_lines())` to clobber empty/refusal hints, or omit `#patch_doc_path_input` sync on dropdown pick. |
