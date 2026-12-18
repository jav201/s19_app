# Rulings, validation-hardening increment 2

Existing canonical requirement `R-FPLG-033` in `REQUIREMENTS.md` (S17) allowed `CRC OK` (downgraded to `warn` style) when non-checksum parse or integrity errors existed and rendered `out-of-order` counts in `warn` style. Under the operator-ratified Validation Policy Constitution and `00-increments.md`, displaying `CRC OK` when parse errors, integrity errors, or conflicting overlaps exist is misleading and non-monotonic record ordering is an informational (`INFO` / `dim`) notice rather than a warning. `R-FPLG-033` is revised at E1 and folded into `REQUIREMENTS.md` at Batch END; existing tests in `tests/test_folio_plugin_dossier.py` and `tests/test_folio_plugin_screen.py` that asserted the legacy `CRC OK` / `warn` out-of-order behavior are updated in `inc-2` E4 to match the revised canon.

Existing canonical requirement `R-FPLG-027` in `REQUIREMENTS.md` (S17) tied A2L `overlap_conflict` to any repeated address write; under `R-VH-010`, `overlap_conflict` reflects true conflicting-byte overlaps rather than identical-byte overwrites. `R-FPLG-027` is clarified at E1/E3 for Batch END folding, and the two A2L overlap fixture helpers (`tests/test_folio_plugin_engine.py:301` and `tests/test_folio_plugin_screen.py:294`) are updated in E4 from identical `b"\x04"` to conflicting `b"\x05"` so they exercise true byte conflicts alongside a dedicated identical-only negative test.

Layered Code-Wire extraction of `inc-1` (`inc-2/extract/extract.json` and `inc-2/extract/diff-report.md`): 33/33 marks matched (`0 nodes without code`, `0 parse_failures`, `45 real calls`). The 27 drift lines in `diff-report.md` reflect standard `in: None` shorthand vs implicit `self` parameter on methods and bare container annotations (`list`, `dict`, `tuple`); zero semantic interface drift exists between `inc-1/graph.md` and `inc-1` code.

E3 ruling notes:
- `F-1` (MAJOR): Fixed by recording the `R-FPLG-027` canon ruling and pinning the E4 fixture updates (`b"\x05"` conflict byte) in `inc-2/interfaces.md` §1 and `03-rulings.md`.
- `F-2` (MAJOR): Fixed by adding `S19InspectorScreen._on_a2l_load_complete` to `inc-2/01-requirements.md`, `inc-2/interfaces.md`, and `inc-2/graph.md` so single-sibling A2L auto-load never swallows snapshot diagnostics in `#s19-status-strip`.
- `F-3` (MAJOR): Fixed in `inc-2/interfaces.md` §1 and `inc-2/graph.md` by computing `warning_count` directly from `len(loader.warnings) + len(identical_overlap_addresses)` and formatting at most `_ERROR_SAMPLE_CAP` (5) overlap samples via `_format_single_overlap_detail`, bounding memory and latency to O(5) instead of O(N).
- `F-4` (MAJOR): Fixed in `inc-2/interfaces.md` §4 by mandating `getattr(rec, "resolved_base", None)` / `getattr(rec, "valid", True)` / `getattr(rec, "record_type", None) == 0x00`, explicit `end <= start` range guards, and `valid_addrs` snapshot in `build_mem_map_s19` fallback.
- `F-5` (MINOR): Fixed in `inc-2/interfaces.md` §2/§3 by pre-sanitizing and filtering empty diagnostic samples before picking leading sample / `(+N more)`, gating dossier warning sample on zero errors/conflicts, and folding `integrity_errs > 0` and `conflict_count > 0` into `compute_snapshot_status_badge`.
- `F-6` (MINOR): Fixed in `inc-2/interfaces.md` and `inc-2/graph.md` (aligned `_build_segments` signature + `has_overlap` union, pinned `r"\blines?\s+\d+"` regex in `_format_warning_samples`, retained live `_compute_crc_badge` call from `_build_header_text`, removed unused `HexRecord` import).

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| R-FPLG-033 | E1 | MAJOR | fixed | `REQUIREMENTS.md` R-FPLG-033 |
| R-FPLG-027 | E1 | MAJOR | fixed | `REQUIREMENTS.md` R-FPLG-027 |
| F-1 | E3 | MAJOR | fixed | `inc-2/interfaces.md` §1 `load_a2l_index`, `inc-2/03-rulings.md` (`R-FPLG-027`) |
| F-2 | E3 | MAJOR | fixed | `inc-2/01-requirements.md` `R-VH-012`, `inc-2/interfaces.md` §3, `inc-2/graph.md` `_on_a2l_load_complete` |
| F-3 | E3 | MAJOR | fixed | `inc-2/interfaces.md` §1 `load_image_snapshot`, `inc-2/graph.md` `load_image_snapshot` |
| F-4 | E3 | MAJOR | fixed | `inc-2/interfaces.md` §4 `build_mem_map_s19`/`build_range_validity_s19`/`build_range_validity_hex` |
| F-5 | E3 | MINOR | fixed | `inc-2/interfaces.md` §2/§3 `compute_snapshot_status_badge`/`render_compact_dossier`/`_build_load_diagnostic_status` |
| F-6 | E3 | MINOR | fixed | `inc-2/interfaces.md` §1/§3, `inc-2/graph.md` `_build_segments`/`_compute_crc_badge` |
| F-7 | E5 | MINOR | fixed | `s19_app/folio_plugin/engine.py` `load_image_snapshot`, `inc-2/interfaces.md` §1 |
| F-8 | E5 | MINOR | fixed | `s19_app/folio_plugin/screen.py` `_build_load_diagnostic_status`, `s19_app/folio_plugin/dossier.py`, `inc-2/interfaces.md` §2/§3, `inc-2/graph.md` |
| F-9 | E5 | MINOR | fixed | `tests/test_vh_inc2_plugin_hexview.py` (`R-FPLG-033/1` span assertions) |
