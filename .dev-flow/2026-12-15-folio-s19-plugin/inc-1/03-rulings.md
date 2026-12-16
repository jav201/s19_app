# Rulings, increment 1

E3 independent design and security review of `s19_app` batch `.dev-flow/2026-12-15-folio-s19-plugin`, increment `inc-1`. All 10 findings ruled `fixed` by the conductor and folded into `01-requirements.md`, `interfaces.md`, and `graph.md` prior to E4 implementation.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `01-requirements.md` `R-FPLG-006`, `R-FPLG-019`; `interfaces.md` `SearchHit`; `graph.md` `check_regex_safety`, `run_query_list` |
| F-2 | E3 | BLOCKER | fixed | `01-requirements.md` `R-FPLG-004`; `interfaces.md` `ParsedQueryLine`; `graph.md` `parse_query_lines`, `run_query_list` |
| F-3 | E3 | BLOCKER | fixed | `01-requirements.md` `R-FPLG-018`, `R-FPLG-028`; `graph.md` `load_image_snapshot`, `load_a2l_index` |
| F-4 | E3 | BLOCKER | fixed | `01-requirements.md` `R-FPLG-027`, `R-FPLG-029`; `interfaces.md` `A2LEnrichedTag`, `A2LIndex`; `graph.md` `load_a2l_index` |
| F-5 | E3 | BLOCKER | fixed | `01-requirements.md` `R-FPLG-025`, `R-FPLG-029`; `interfaces.md` `NearbyRegion`, `QueryRunResult`; `graph.md` `extract_nearby_region`, `run_query_list` |
| F-6 | E3 | MAJOR | fixed | `01-requirements.md` `R-FPLG-022`, `R-FPLG-025`; `graph.md` `extract_nearby_region`, `build_heatmap_bins` |
| F-7 | E3 | MAJOR | fixed | `01-requirements.md` `R-FPLG-016`, `R-FPLG-017`, `R-FPLG-025`; `interfaces.md` `ImageSnapshot`, `SegmentInfo`, `NearbyByte`, `NearbyRegion`; `graph.md` `load_image_snapshot`, `extract_nearby_region` |
| F-8 | E3 | MAJOR | fixed | `01-requirements.md` `R-FPLG-017`; `graph.md` `load_image_snapshot` |
| F-9 | E3 | MAJOR | fixed | `01-requirements.md` `R-FPLG-007`, `R-FPLG-008`, `R-FPLG-009`, `R-FPLG-010`, `R-FPLG-011`, `R-FPLG-012`, `R-FPLG-014`, `R-FPLG-021`, `R-FPLG-024`, `R-FPLG-031`; `graph.md` |
| F-10 | E3 | MINOR | fixed | `interfaces.md` Implementation Addenda (`s19_app/folio_plugin/engine.py`, `s19_app/folio_plugin/query.py`) |
| F-11 | E5 | BLOCKER | fixed | `01-requirements.md` `R-FPLG-006`; `interfaces.md`; `graph.md` `check_regex_safety`; `s19_app/folio_plugin/query.py` |
| F-12 | E5 | BLOCKER | fixed | `s19_app/folio_plugin/engine.py` `_iter_glob_matches` |
| F-13 | E5 | MAJOR | fixed | `s19_app/folio_plugin/engine.py` `_open_regular_file_checked` |
| F-14 | E5 | MAJOR | fixed | `s19_app/folio_plugin/engine.py` `_iter_glob_matches` |
| F-15 | E5 | MAJOR | fixed | `s19_app/folio_plugin/engine.py` `_iter_regex_matches` |
| F-16 | E5 | MAJOR | fixed | `01-requirements.md` `R-FPLG-012`; `graph.md` `parse_query_lines`; `s19_app/folio_plugin/query.py` `_parse_txt_rule` |
| F-17 | E5 | MAJOR | fixed | `tests/test_folio_plugin_engine.py` (`test_r_fplg_025_byte_classes_and_safe_gap_style`, `_patch_identity_mismatch`) |
| F-18 | E5 | MINOR | fixed | `s19_app/folio_plugin/query.py` `_has_quantified_alternation`, `check_regex_safety` |
| F-19 | E5 | MINOR | fixed | `s19_app/folio_plugin/engine.py` `load_a2l_index` |
| F-20 | E5 | MINOR | fixed | `s19_app/folio_plugin/engine.py` `run_query_list` split and helper docstrings |
| F-21 | E5 | MINOR | deferred | `s19_app/folio_plugin/engine.py` `_iter_regex_matches` |
| F-22 | E5 | MINOR | deferred | `s19_app/folio_plugin/query.py` `_walk_regex_subpattern`, `_BRACE_QUANT_RE` |

## E3 finding rulings and resolutions

### F-1 (BLOCKER, design-gap) — Superlinear ReDoS, huge repeats, match cap, empty matches, non-ASCII

- Resolved via `re._parser.parse` AST validation in `check_regex_safety`: rejects non-ASCII, length above 256, backreferences, lookarounds, nested quantifiers, quantified alternations, repeat counts above 64, more than 1 wide variable quantifier per branch, and more than 4 variable quantifiers per branch.
- Search executes over bounded printable-ASCII windows (`MAX_ASCII_RUN_WINDOW = 1024`), skips zero-length hits, and caps `SearchHit.matched_bytes` at `MAX_MATCH_BYTES = 128`.

### F-2 (BLOCKER, design-gap) — Exponential `glob:` backtracking and zero-length ghost hits

- Resolved by replacing backtracking regex compilation for `glob:` with linear non-backtracking `glob_segments` matching over printable ASCII runs (`MAX_GLOB_LEN = 128`, consecutive `*` collapsed, `MAX_GLOB_STARS = 8`, rejecting `*`-only and non-ASCII globs, treating regex metacharacters literally).

### F-3 (BLOCKER, design-gap) — Symlink policy, TOCTOU/FIFO hang, and non-UTF-8 S19 crash

- Resolved by pinning symlink refusal (`O_RDONLY | O_NONBLOCK | O_NOFOLLOW` + `fstat` regular-file and size check + `/proc/self/fd/{fd}` on Linux with post-parse identity verification fallback) and catching `(OSError, UnicodeDecodeError, ValueError)` as structured errors.

### F-4 (BLOCKER, design-gap) — `a2l_cache` degraded hit maps, hardcoded `overlap_conflict=False`, cache policy, normalization

- Resolved by performing read-only `a2l_cache.read_entry` lookup (zero disk writes) and rebuilding `record_layouts_by_name`, `compu_methods_by_name`, and `compu_tabs_by_name` from `sections` on cache hits, degrading any cache `OSError` to `parse_a2l_file`, computing true `overlap_conflict` against `snapshot.overlap_addresses`, normalizing `unit` (`unit` or `compu_method_unit`) and `byte_size` (`None -> 0`), and validating 32-bit pin addresses.

### F-5 (BLOCKER, design-gap) — Unbounded `NearbyByte` allocation on large A2L tags and uncapped total regions

- Resolved by capping displayed target span at `MAX_NEARBY_TARGET_DISPLAY_BYTES = 64` while classifying `OVERLAP`/`GAP`/`OK` over the full `[target_addr, target_addr + target_len)` span via `range_in_sorted_ranges` and bisected sorted overlap addresses, plus capping total nearby regions per run at `MAX_TOTAL_NEARBY_REGIONS = 200` with `regions_truncated: bool`.

### F-6 (MAJOR, design-gap) — `0xFFFFFFFF` half-open truncation, single-byte heatmap bins, out-of-range pins

- Resolved by clamping half-open `window_end` to `0x100000000`, using `bisect_right` on bin `end_addr` boundaries for all heatmap coverage/hit/pin/overlap lookups with zero-width guard, and skipping out-of-span pins during binning while preserving them in `pinned_addresses`.

### F-7 (MAJOR, design-gap) — `inc-2` and `inc-3` interface sufficiency and theme safety

- Resolved by adding `valid_record_count`, `checksum_error_count`, and `integrity_notice_count` to `ImageSnapshot`, pinning `SegmentInfo.occupancy_ratio` to `byte_count / snapshot.byte_count`, never calling `_hex_byte_style(None)`, adding theme-neutral `NearbyByte.byte_class`, and widening `NearbyRegion.source_kind` to `"addr" | "a2l" | "hit"`.

### F-8 (MAJOR, design-gap) — Intel HEX overlap derivation state machine

- Resolved by pinning exact `0x02` extended-segment, `0x04` extended-linear, `0x00` data (including bad-checksum records), and `0x01` EOF replay matching `IntelHexFile._load()` 1:1.

### F-9 (MAJOR, design-gap) — Query parsing, hit-cap, top-ASCII, and engine-sanitization clarifications

- Resolved: `MAX_TOTAL_HITS` never aborts `addr:`/`a2l:` rules and sets `truncated` only when a hit beyond the cap is dropped; `hex:` validates even length per whitespace token; `addr:` uses strict unsigned hex grammar; whitespace-preceded `#` splits before leading-space strip; lines split strictly on CR/LF; `sanitize_query_label` covers engine file-derived strings; `TopAsciiString.length == len(text)` with clamped `min_len >= 1` and `limit >= 0`.

### F-10 (MINOR, impl) — Lazy `s19_app.tui` import, single-pass S19 ranges, `heapq.nlargest`, census guard

- Recorded in `interfaces.md` Implementation Addenda for E4 workers.

## Verified safety claims (from E3 review)

- `enrich_a2l_tags_with_values` accepts `MappingProxyType` without mutation.
- `S19File.get_memory_map()` and `build_mem_map_s19(s19)` are identical on valid, bad-checksum, and overlapping records.
- `a2l_cache` refuses repository paths and uses private `0o700` user cache directories.
- Python 3.11.18 `fnmatch` uses atomic groups for `a2l:` tag globbing.
- Standing guards `tests/test_deps_seam_law.py` and `tests/test_engine_unchanged.py` stay clean for `s19_app/folio_plugin/`.

## Checks not run at E3 (and why)

- Test case `full`/`partial` mark audit: test cases are authored at E4.
- Pytest suite, `compileall`, negative-control mutant runs, and live fuzzing: no product code exists yet at E3.
- Windows-specific reparse-point execution: Linux host only; Windows paths audited statically.

## E5 finding rulings and resolutions

- **F-11 (BLOCKER, design-gap):** Fixed by counting sequential `BRANCH` nodes as variable choices and capping per-branch multiplicative choice product at `MAX_REGEX_CHOICE_PRODUCT = 512` (`MAX_REGEX_WIDE_CHOICE_PRODUCT = 4` when a wide quantifier is present) in `check_regex_safety`, `R-FPLG-006`, `interfaces.md`, and `graph.md`.
- **F-12 (BLOCKER, impl):** Fixed by replacing per-occurrence DP restarts in `_iter_glob_matches` with a single linear `O(K * N)` sliding-window active-deque matcher across the printable run.
- **F-13 (MAJOR, impl):** Fixed by catching `(OSError, ValueError)` around `os.lstat` and `os.open` in `_open_regular_file_checked` so embedded-NUL paths return sanitized errors.
- **F-14 (MAJOR, impl):** Fixed by separating `min_match_start` (updated only on emitted matches) from scan position in `_iter_glob_matches` so leading `*` never truncates after failed earlier matches.
- **F-15 (MAJOR, impl):** Fixed by executing `compiled.finditer(data, win_offset, win_end)` with half-window overlap (`512` B) and internal-end `$` guard in `_iter_regex_matches`.
- **F-16 (MAJOR, design-gap):** Fixed by enforcing `_is_printable_ascii(pattern)` in `_parse_txt_rule` and updating `R-FPLG-012` and `graph.md`.
- **F-17 (MAJOR, impl):** Fixed by patching `engine._hex_byte_style` directly with a non-empty call assertion and splitting `_patch_identity_mismatch` to mutate `lstat` on the post-parse `_verify_regular_file_identity` call.
- **F-18 (MINOR, impl):** Fixed by rejecting `re.VERBOSE` (`(?x)`) in `check_regex_safety`, ignoring `(?#...)` comment groups, and matching valid `{m,n}` braces in `_has_quantified_alternation`.
- **F-19 (MINOR, impl):** Fixed by moving lazy `s19_app.tui` imports inside the `try: ... finally: os.close(fd)` block in `load_a2l_index`.
- **F-20 (MINOR, impl):** Fixed by extracting `_eval_search_rule`, `_eval_addr_rule`, and `_eval_a2l_rule` helpers from `run_query_list` and upgrading non-trivial private helper docstrings.
- **F-21 (MINOR, impl):** Deferred to backlog — greedy `$`/`\Z`-anchored regex on >1024-byte printable runs can match artificial `win_end + 1` probe bound; non-blocking and zero security/latency risk.
- **F-22 (MINOR, impl):** Deferred to backlog — scoped `(?x:(a|b) +)` and `{,n}` on single-char `IN` alternations; zero ReDoS risk because CPython optimizes single-char `a|b` to linear `IN` while multi-char alternations remain blocked by AST `BRANCH` checks.
