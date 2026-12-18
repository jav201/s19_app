# Rulings, validation-hardening increment 4

Existing canonical requirement `R-VAL.31` in `REQUIREMENTS.md` (S3) grouped A2L duplicate symbols ignoring case (`name.lower()`) across the entire file. Per ASAM MCD-2 MC 1.7.1 §3.2, C/ASAP2 identifiers are case-sensitive (`RPM` and `rpm` are distinct identifiers) and scoped per `MODULE`. Under `00-increments.md` (`US-VH5`) and `folio-a2l` v1.2 parity, `R-VAL.31` is revised at E1 to case-sensitive per-`MODULE` `A2L_DUPLICATE_SYMBOL` (`ERROR`) covering `MEASUREMENT`, `CHARACTERISTIC`, and `AXIS_PTS`, and folded into `REQUIREMENTS.md` at Batch END; `_DUP_CASE_A2L` in `tests/test_tui_a2l_issue_recolor.py:65` (which used `RPM` + `rpm` as its duplicate fixture) is updated in `inc-4` E4 to exact-case `RPM` + `RPM` while preserving all UI recolor unit tests (`test_tui_a2l_issue_recolor.py:601`). Locked `tests/test_validation_a2l.py` already uses exact-case `RPM` + `RPM` and stays unmodified.

Existing canonical requirement `R-VAL.33` in `REQUIREMENTS.md` (S3) described checking `GROUP`/`FUNCTION` inline and child reference blocks against tag names only, and the legacy code in `s19_app/validation/rules.py` scanned only inline `section["lines"]` against `MEASUREMENT`/`CHARACTERISTIC` tags (causing both false negatives on `/begin REF_*` child blocks and false positives on valid `AXIS_PTS`, `BLOB`, and `INSTANCE` references). `R-VAL.33` is clarified/revised at E1 to scan both inline lines and child reference blocks (`REF_CHARACTERISTIC`, `REF_MEASUREMENT`, `DEF_CHARACTERISTIC`, `IN_MEASUREMENT`, `OUT_MEASUREMENT`, `LOC_MEASUREMENT`) and resolve against per-module `MEASUREMENT`, `CHARACTERISTIC`, `AXIS_PTS`, `BLOB`, and `INSTANCE` symbols while ignoring `NO_INPUT_QUANTITY` and `NO_COMPU_METHOD`. Locked `tests/test_validation_a2l.py:29-44` stays unmodified and green.

Layered Code-Wire extraction of `inc-1 + inc-2 + inc-3` (`inc-4/extract/extract.json` and `inc-4/extract/diff-report.md`): 80/80 marks matched (`0 nodes without code`, `0 parse_failures`, `133 real calls`). Drift counts reflect standard graph shorthand (`in: None`, bare containers, implicit `self`); zero semantic interface drift exists.

E3 ruling notes (all 11 findings fixed before E4):
- `F-1` (BLOCKER): Fixed in `inc-4/interfaces.md` §4 (`mac_view.py` maps `S19_NO_TERMINATOR -> S19-NO-TERMINATOR`, `S19_COUNT_MISMATCH -> S19-COUNT-MISMATCH`, `HEX_NO_EOF -> HEX-NO-EOF`, suppresses duplicate `S19-AFTER-TERMINATOR` / `HEX-AFTER-EOF` when `S19_TRAILING_*` / `HEX_TRAILING_*` is present, retains loader-exception fallback, and writes back `report.issues = issues`).
- `F-2` (BLOCKER): Fixed in `inc-4/interfaces.md` §3 (`firmware_findings_to_issues` normalizes severity via `.strip().upper()`, validates non-bool `int` line_number/address, and forwards stringified `details`).
- `F-3` (BLOCKER): Fixed by recording explicit E4 updates for 5 non-locked test pins under operator-approved unfreeze and inc-4 policy: (1) unfreeze `s19_app/validation/rules.py` in `tests/test_tui_issues_triage_b94.py:269` (re-frozen post-merge with `test_engine_unchanged.py` and `test_tui_directionb.py`); (2) guard `(row[_SYMBOL] or "").casefold()` in `tests/test_validation_service_supplemental.py:320`; (3) scope `tests/test_tui_issues_triage_b94.py:204-218` to unrecognized blocks + `_FROBNICATE` for its `R-VAL-032.3` oracle; (4) update `tests/test_synth_release_case.py:128` (`VALUE_0001` at `0x0` emits `INFO A2L_ZERO_ADDRESS` per ratified policy) and `tests/test_b101_inc11_acceptance.py:225-292` to the exact inc-4 policy counts (including the real segment overflow, overlap conflict, unmapped address, and zero-address findings in `firmware_issues.a2l`).
- `F-4` (BLOCKER): Fixed in `inc-4/interfaces.md` §2 (`validate_a2l_structure` backfills `READ_WRITE`/`READ_ONLY`/`CALIBRATION_ACCESS` on `MEASUREMENT`/`CHARACTERISTIC`/`AXIS_PTS` and `SYMBOL_LINK` on `AXIS_PTS` from `a2l_data["sections"]`, staying inside the 4-source-file budget).
- `F-5` (BLOCKER): Fixed in `inc-4/interfaces.md` §2 (`validate_a2l_structure` collects `BLOB`/`INSTANCE` names per `module_index` directly from `sections` and checks unscoped synthetic `declared_spans` alongside `known_by_module[mod_idx]`).
- `F-6` (BLOCKER): Fixed in `inc-4/interfaces.md` §2 (`known_by_module`/`global_known` unions `effective_tags`, `a2l_data.get("tags")`, `a2l_data.get("axis_pts")`, and `BLOB`/`INSTANCE` sections, preventing false-positive `A2L_BROKEN_REFERENCE` when `validation_service.py:331` passes `tags=[]`).
- `F-7` (MAJOR): Fixed in `inc-4/interfaces.md` §2 (added `_parse_bit_mask` handling both `"bit_mask"` and `"bit_org"` string without `int(..., 0)` octal traps, endian fallback `asam_byte_order -> effective_byte_order -> endian`, and unresolved-include `"line"` / `"line_number"` lookup).
- `F-8` (MAJOR): Fixed in `inc-4/interfaces.md` §2 (deduplicate identical overlap tuples before sweep, `(end, sort_idx, sym)` heapq keys, total issue cap + 200k pair cap, `prefix_max_end` backward scan for overlapping segments, zero import from `s19_app.tui`).
- `F-9` (MAJOR): Fixed in `inc-4/interfaces.md` §1 (lookahead-bounded non-backtracking OSC/DCS/SOS/PM/APC patterns eliminating payload leaks before ESC and 8-bit OSC 7-bit ST over-consumption).
- `F-10` (MAJOR): Fixed in `inc-4/interfaces.md` §2/§3 (treat `offset in (None, -1)` as no mirror offset in `A2L_SEGMENT_OVERLAP`; scope `MEMORY_SEGMENT` duplicate definitions to `source_section == "MEMORY_SEGMENT"`; unify `COMPU_TAB`/`COMPU_VTAB`/`COMPU_VTAB_RANGE`; accept enclosed `a_link == b_link` as `INFO A2L_SUBVIEW` and read-only non-MEAS partial overlaps as `WARNING A2L_OVERLAP_PARTIAL_MEAS`; coerce `overlapped_addresses` to `set`, sort via `_sorted_in_slices` respecting `SORT_SLICE`, preserve `metrics.a2l_in_s19` at `0x0`, and never emit `A2L_INVALID_ADDRESS` for `address is None`).
- `F-11` (MINOR): Fixed in `inc-4/graph.md` (`S19TuiApp._compute_mac_view_payload` exact 3-arg signature) and pinned bare `S19File` / `deps.IntelHexFile` seam + `EXPECTED_SCANNED_TEST_FILES` bump for E4.

E5 ruling notes (all 8 findings fixed test-first, 9/9 RED -> 55/55 GREEN, 7/7 mutants re-killed):
- `F-12` (MAJOR): Fixed in `s19_app/validation/rules.py` by factoring `_has_invalid_address(sym)` (`raw_addr_bad or eff_addr_bad`) and skipping invalid-address symbols in `_span_bounds`, `_check_a2l_overlaps`, and `_check_a2l_segments_and_metadata`.
- `F-13` (MAJOR): Fixed in `s19_app/validation/rules.py` (`_walk_sections` / `_apply_backfill`) by storing `backfill_by_line[(mod_idx, sec, name, start_line)] = bf` unconditionally (including `{}`) and checking `line_key in backfill_by_line` before falling back to `backfill_by_name`.
- `F-14` (MAJOR): Fixed in `s19_app/validation/engine.py` (`validate_artifact_consistency`) by bounding `overlap_set`, raw `addr`, and `effective_address` to `0 <= addr < 2**64` so negative/overflow values never emit malformed `0x-...` hex or spurious cross issues.
- `F-15` (MINOR): Fixed in `s19_app/validation/rules.py` (`_check_a2l_segments_and_metadata`) by removing the `min(_MAX_A2L_ADDRESS_SPACE, ...)` clamp on `sym_end` so 64-bit top-of-space `A2L_SEGMENT_OVERFLOW` is reported accurately.
- `F-16` (MINOR): Fixed in `s19_app/validation/rules.py` (`validate_a2l_structure`) by normalizing `start_line` and `address` to `int` or `None` in `axis_keys_in_tags` / `ap_key` before hashing.
- `F-17` (MINOR): Fixed in `s19_app/validation/rules.py` (`_check_a2l_segments_and_metadata`) by scanning `IF_DATA`-filtered `raw_segments` unconditionally for `MEMORY_SEGMENT` duplicate definitions rather than gating on `not sections`.
- `F-18` (MINOR): Fixed in `s19_app/validation/rules.py` (`_first_section_token`, `_collect_group_function_refs`) by stripping `/* ... */` and `//` comments across multi-line section headers and unlexed `GROUP`/`FUNCTION` lines while preserving hostile bracket tokens.
- `F-19` (MINOR): Fixed in `s19_app/validation/model.py` (`_scrub_issue_message`: `max_length <= 0` returns `""`, 7-bit OSC/DCS stop on `\x9c`) and `s19_app/validation/engine.py` (`firmware_findings_to_issues`: handles `ValidationSeverity` enum instances via `.value`).

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| R-VAL.31 | E1 | MAJOR | fixed | `REQUIREMENTS.md` R-VAL.31 |
| R-VAL.33 | E1 | MAJOR | fixed | `REQUIREMENTS.md` R-VAL.33 |
| F-1 | E3 | BLOCKER | fixed | `inc-4/interfaces.md` §4 `S19TuiApp._compute_mac_view_payload` |
| F-2 | E3 | BLOCKER | fixed | `inc-4/interfaces.md` §3 `firmware_findings_to_issues` |
| F-3 | E3 | BLOCKER | fixed | `inc-4/03-rulings.md` (5 non-locked test pins + `test_tui_issues_triage_b94.py` unfreeze) |
| F-4 | E3 | BLOCKER | fixed | `inc-4/interfaces.md` §2 `validate_a2l_structure` (`READ_WRITE`/`AXIS_PTS` backfill) |
| F-5 | E3 | BLOCKER | fixed | `inc-4/interfaces.md` §2 `validate_a2l_structure` (`BLOB`/`INSTANCE` module scoping) |
| F-6 | E3 | BLOCKER | fixed | `inc-4/interfaces.md` §2 `validate_a2l_structure` (union `a2l_data["tags"]`) |
| F-7 | E3 | MAJOR | fixed | `inc-4/interfaces.md` §2 `_parse_bit_mask`, endian fallback, `line` key |
| F-8 | E3 | MAJOR | fixed | `inc-4/interfaces.md` §2 `_check_a2l_overlaps`, `_check_a2l_segments_and_metadata` |
| F-9 | E3 | MAJOR | fixed | `inc-4/interfaces.md` §1 `_scrub_issue_message` |
| F-10 | E3 | MAJOR | fixed | `inc-4/interfaces.md` §2/§3 `rules.py`, `engine.py` |
| F-11 | E3 | MINOR | fixed | `inc-4/graph.md` `_compute_mac_view_payload`, `inc-4/interfaces.md` §4 |
| F-12 | E5 | MAJOR | fixed | `s19_app/validation/rules.py` `_has_invalid_address`, `_span_bounds`, `_check_a2l_overlaps`, `_check_a2l_segments_and_metadata` |
| F-13 | E5 | MAJOR | fixed | `s19_app/validation/rules.py` `validate_a2l_structure` (`_walk_sections`, `_apply_backfill`) |
| F-14 | E5 | MAJOR | fixed | `s19_app/validation/engine.py` `validate_artifact_consistency` |
| F-15 | E5 | MINOR | fixed | `s19_app/validation/rules.py` `_check_a2l_segments_and_metadata` |
| F-16 | E5 | MINOR | fixed | `s19_app/validation/rules.py` `validate_a2l_structure` (`axis_keys_in_tags`) |
| F-17 | E5 | MINOR | fixed | `s19_app/validation/rules.py` `_check_a2l_segments_and_metadata` (`A2L_DUPLICATE_DEFINITION`) |
| F-18 | E5 | MINOR | fixed | `s19_app/validation/rules.py` `_first_section_token`, `_collect_group_function_refs` |
| F-19 | E5 | MINOR | fixed | `s19_app/validation/model.py` `_scrub_issue_message`, `s19_app/validation/engine.py` `firmware_findings_to_issues` |
