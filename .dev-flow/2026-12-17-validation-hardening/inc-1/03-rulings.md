# Rulings, validation-hardening increment 1

Existing canonical requirement `R-HEX.10` in `REQUIREMENTS.md` (S1.4) allowed an invalid-checksum Intel HEX address-base record (type 02 or type 04) to mutate the active extended address base for subsequent records. Under the operator-ratified Validation Policy Constitution (`HEX-CHK-01`), corrupt address-base records must never corrupt subsequent valid addresses; `R-HEX.10` is revised at E1 and folded into `REQUIREMENTS.md` at Batch END alongside sibling S1 canon clarifications (`R-HEX.1`, `R-HEX.2`, `R-HEX.9`, `R-VAL.57`, `R-IMG.1`, `R-IMG.3`, `R-READ-007.3`, `R-READ-007.4`).

Standing engine-frozen guard (`tests/test_engine_unchanged.py`, `tests/test_tui_directionb.py::test_tc031_*`): operator explicitly approved unfreezing `s19_app/core.py`, `s19_app/hexfile.py`, and `s19_app/validation` for this validation-hardening batch, followed by a post-merge re-freeze PR per `CLAUDE.md`. Locked engine test files (`tests/test_core_srecord_validation.py`, `tests/test_hexfile.py`) remain unmodified (`test_tc032`).

E3 ruling notes:
- `F-1` (BLOCKER): Fixed by pinning the exact cross-increment `inc-1` to `inc-2` handoff contract in `inc-1/interfaces.md` (`folio_plugin/engine.py` remains owned by `inc-2` per the operator-approved `00-increments.md`, replacing `_replay_hex_records` with `get_validated_memory_map()` + `get_overlap_addresses()` / `get_overlap_details()` and rejecting 0-record `Invalid UTF-8` files as `ImageLoadResult(snapshot=None, error=...)`, keeping `tests/test_folio_plugin_engine.py` green with zero test changes at `inc-2` and Batch END).
- `F-2` (BLOCKER): Fixed in `inc-1/interfaces.md` and `graph.md` by validating fixed Intel HEX header hex fields (`H-3`, `H-5`, `H-6`) before length mismatch (`H-4`), preserving locked `tests/test_hexfile.py::test_hex_parse_error_is_reported`.
- `F-3` (BLOCKER): Fixed in `inc-1/interfaces.md` and `graph.md` by handling `isinstance(raw_data, str)` in `S19File._load`, preserving `tests/test_alp_s19_read_once.py`.
- `F-4` (BLOCKER): Fixed in `inc-1/interfaces.md` and `graph.md` by pinning `sanitize_diagnostic_text` in `s19_app/core.py` (never named `safe_text` or `_CONTROL_SCRUB`, never importing `s19_app.utils.safe_text`) and documenting sanctioned `_ENGINE_PATHS` unfreeze edits.
- `F-5` (MAJOR): Fixed in `inc-1/01-requirements.md` and `inc-1/graph.md` (replaced vacuous `T-1` with `'S105-001AABB55'`, fixed checksum in `T-4` to `'S1051234AABB4F'`, added all 18 missing public/helper nodes to Slice and `graph.md`).
- `F-6` (MAJOR): Fixed in `inc-1/01-requirements.md`, `inc-1/interfaces.md`, and `inc-1/graph.md` (`\A[0-9A-Fa-f]+\Z` + `.fullmatch()`, ASCII-only strip, sequence-first 7-bit/8-bit C1/OSC/CSI/bidi/`U+061C` sanitization capped at 256 chars, sanitized `SRecord` errors, and sanitization pass-threshold cases).
- `F-7` (MAJOR): Fixed in `inc-1/01-requirements.md`, `inc-1/interfaces.md`, and `inc-1/graph.md` (explicit post-EOF loop, `HexRecord.resolved_base` and `validation_errors`, shared `_resolve_hex_addresses` preventing 33-bit wrap on bad-checksum `00`, `HEX-EMPTY` text + co-emission, `03` CS:IP 32-bit layout).
- `F-8` (MAJOR): Fixed in `inc-1/01-requirements.md`, `inc-1/interfaces.md`, and `inc-1/graph.md` (unified `get_validation_findings()` counts eliminating checksum double-counting, 10-item cap per stdout category, explicit S19/HEX extension routing before bounded non-blocking BOM-aware prefix sniff, clean `OSError` handling).
- `F-9` (MAJOR): Fixed in `inc-1/interfaces.md` and `inc-1/graph.md` (O(R) monotonic fast-path + O(R log R) interval-sweep `_compute_overlap_state`, zero extra memory-dict allocation in `S19File._load`, single `IntelHexFile.memory` + `_invalid_only_addresses`, lazy ASD-STE100 formatting, safe `set_bytes_at`/`set_string_at` with checksum recomputation and cache invalidation, None-safe finding sort key, idempotent fresh-list queries).
- `F-10` (MINOR): Fixed in `inc-1/01-requirements.md`, `inc-1/interfaces.md`, `inc-1/graph.md`, and `03-rulings.md` (`S0`-to-`S9` trailing classification with optional BOM, BOM strip before `splitlines()`, distinct byte value tracking beyond 16 writers, sibling S1 canon revision notes, `invalid_addresses` and `build_mem_map_s19` handoff).

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| R-HEX.10 | E1 | MAJOR | fixed | `REQUIREMENTS.md` R-HEX.10 |
| F-1 | E3 | BLOCKER | fixed | `inc-1/interfaces.md` Cross-Increment Handoff Contracts (`inc-2` `folio_plugin/engine.py`) |
| F-2 | E3 | BLOCKER | fixed | `inc-1/interfaces.md` §2 `IntelHexFile._load`, `inc-1/graph.md` `IntelHexFile._load` |
| F-3 | E3 | BLOCKER | fixed | `inc-1/interfaces.md` §1 `S19File._load`, `inc-1/graph.md` `S19File._load` |
| F-4 | E3 | BLOCKER | fixed | `inc-1/interfaces.md` `sanitize_diagnostic_text` & Cross-Increment Handoff, `inc-1/graph.md` |
| F-5 | E3 | MAJOR | fixed | `inc-1/01-requirements.md` Slice, `inc-1/graph.md` Nodes `T-1..T-60` |
| F-6 | E3 | MAJOR | fixed | `inc-1/01-requirements.md` `R-VH-001`/`R-VH-009`, `inc-1/interfaces.md`, `inc-1/graph.md` |
| F-7 | E3 | MAJOR | fixed | `inc-1/01-requirements.md` `R-VH-004`/`R-VH-005`, `inc-1/interfaces.md` `_resolve_hex_addresses`, `inc-1/graph.md` |
| F-8 | E3 | MAJOR | fixed | `inc-1/01-requirements.md` `R-VH-009`, `inc-1/interfaces.md` §3, `inc-1/graph.md` `_load_firmware_for_verify`/`dispatch` |
| F-9 | E3 | MAJOR | fixed | `inc-1/interfaces.md` `_compute_overlap_state` & §1/§2, `inc-1/graph.md` |
| F-10 | E3 | MINOR | fixed | `inc-1/01-requirements.md` `R-VH-003`/`R-VH-006`, `inc-1/interfaces.md`, `inc-1/03-rulings.md` |
| F-11 | E5 | MAJOR | fixed | `s19_app/cli.py` `_load_firmware_for_verify`, `inc-1/01-requirements.md` `R-VH-009`, `inc-1/interfaces.md` §3, `inc-1/graph.md` |
| F-12 | E5 | MAJOR | fixed | `s19_app/core.py` `S19File`/`print_header`, `s19_app/hexfile.py` `IntelHexFile` |
| F-13 | E5 | MINOR | fixed | `tests/test_vh_inc1_s19_hex_cli.py`, `inc-1/02-test-cases-core.md` |
| F-14 | E5 | MINOR | fixed | `s19_app/core.py` `_format_single_overlap_detail`/`_load`/`set_bytes_at` |
