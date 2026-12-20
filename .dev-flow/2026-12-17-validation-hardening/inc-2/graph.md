# s19_app validation hardening — increment 2 graph

## Nodes

_format_warning_samples
req: R-VH-010
in: Sequence warnings
out: tuple[str, ...] samples
func: builds up to 5 sanitized single-line ASD-STE100 warning summaries from core loader warnings
examples: (T-1) warnings `[{'line_number': 2, 'message': 'Identical byte overwrite at 0x00001000: value 0xAA written 2 times (lines 1 (S1), 2 (S1)).'}]` -> 1-element sanitized tuple; (T-2) warning with ANSI escape -> stripped clean
module: s19_app/folio_plugin/engine.py

_build_segments
req: R-VH-010
in: Sequence ranges, int total_bytes, Sequence sorted_overlaps, Sequence sorted_conflicts=(), Sequence sorted_identical=()
out: tuple[SegmentInfo, ...] segments
func: summarizes contiguous half-open ranges with overlap count, occupancy ratio, conflict flag, identical-only flag, and has_overlap union
examples: (T-3) range `[(0x1000, 0x1010)]` with sorted_overlaps `[0x1004]` sorted_conflicts `[0x1004]` -> has_overlap True has_conflict_overlap True has_identical_overlap False; (T-4) range `[(0x1000, 0x1010)]` with sorted_overlaps `[]` sorted_identical `[0x1004]` -> has_overlap True has_conflict_overlap False has_identical_overlap True
module: s19_app/folio_plugin/engine.py

load_image_snapshot
req: R-VH-010
in: Path path, int max_bytes=33554432
out: ImageLoadResult result
func: loads S19 or Intel HEX snapshot using hardened core validated memory, conflict vs identical overlaps, O(cap) bounded overlap sample formatting, warnings, info notices, and rejects binary non-UTF-8 zero-record files
examples: (T-5) Intel HEX with bad-checksum type 04 + valid overlap at 0x08000010 -> mem_map uses validated memory and conflict_overlap_addresses contains 0x08000010; (T-6) binary non-UTF-8 bytes in `.s19` -> snapshot None and structured error; (T-7) identical-byte overwrite S19 -> identical_overlap_addresses populated, conflict_overlap_addresses empty, warning_count 1
module: s19_app/folio_plugin/engine.py

load_a2l_index
req: R-VH-010
in: Path a2l_path, ImageSnapshot snapshot, int max_bytes=67108864
out: A2LLoadResult result
func: enriches A2L symbols against snapshot and sets overlap_conflict strictly from conflict_overlap_addresses rather than identical-only overwrites
examples: (T-8) A2L tag covering identical-only overlap -> overlap_conflict False; (T-9) A2L tag covering conflicting overlap -> overlap_conflict True
module: s19_app/folio_plugin/engine.py

compute_snapshot_status_badge
req: R-FPLG-033, R-VH-011
in: ImageSnapshot snapshot
out: tuple badge
func: computes truthful primary status badge returning CRC OK only when zero errors and zero conflicting overlaps exist, IMG ERR on non-CRC errors or conflicts, CRC N/A on zero records, and CRC ERR on checksum errors
examples: (T-10) clean snapshot -> `('CRC OK', 'ready', 0, 0, 0)`; (T-11) snapshot with 1 parse error and 0 checksum errors -> `('IMG ERR', 'alert', 1, 0, 0)`; (T-12) snapshot with 1 conflict overlap and 0 load errors -> `('IMG ERR', 'alert', 0, 0, 1)`; (T-13) snapshot with 1 identical overlap only -> `('CRC OK', 'ready', 0, 0, 0)`
module: s19_app/folio_plugin/dossier.py

_append_segment_narrow
req: R-FPLG-033
in: list lines, SegmentInfo seg, str range_str, str size_str, int width, Mapping styles
out: None
func: renders 2-line narrow segment row coloring !OVL in alert for conflicts and warn for identical-only overlaps
examples: (T-14) identical-only SegmentInfo at width 28 -> `!OVL` present and styled with warn color
module: s19_app/folio_plugin/dossier.py

_append_segment_rows
req: R-FPLG-033
in: list lines, Sequence segments, int max_segments, int width, Mapping styles
out: None
func: renders contiguous segment rows coloring !OVL in alert for conflicts and warn for identical-only overlaps
examples: (T-15) conflict segment vs identical-only segment at width 60 -> conflict `!OVL` styled alert, identical `!OVL` styled warn
module: s19_app/folio_plugin/dossier.py

render_compact_dossier
req: R-FPLG-033
in: ImageSnapshot snapshot, int width=60, Mapping? pal=None, int max_segments=6, int max_ascii=4, int max_head_bytes=16, int max_lines=40
out: Text doc
func: renders compact dossier with truthful IMG ERR vs CRC OK status, alert conflicts, warn identical overwrites and warning sample, and dim INFO out-of-order badge
examples: (T-16) snapshot with parse error -> `IMG ERR` in alert and `CRC OK` absent; (T-17) snapshot with out_of_order_count 3 -> `3 out-of-order` styled in dim, not warn; (T-18) snapshot with identical overwrite and 0 errors -> `dup ovl` and warning sample rendered in warn
module: s19_app/folio_plugin/dossier.py

_compute_crc_badge
req: R-VH-011
in: ImageSnapshot snapshot
out: tuple badge
func: delegates to compute_snapshot_status_badge returning 4-tuple for inspector header parity
examples: (T-19) snapshot with parse error -> `('IMG ERR', 'alert', 1, 0)`
module: s19_app/folio_plugin/screen.py

S19InspectorScreen._build_header_text
req: R-VH-011
in: None
out: Text header
func: builds single-line inspector header showing truthful IMG ERR vs CRC OK badge, conflict overlap alert, identical overlap and warning badges, and dim INFO out-of-order badge
examples: (T-20) snapshot with parse error -> header contains `IMG ERR` and `parse err`, never `CRC OK`; (T-21) snapshot with conflict overlap + out-of-order -> header contains `ovl conflict` in alert and `out-of-order` in dim
module: s19_app/folio_plugin/screen.py

S19InspectorScreen._build_load_diagnostic_status
req: R-VH-012
in: ImageSnapshot snapshot
out: Text? status
func: builds sanitized single-line alert or zero-error warn status text surfacing offending snapshot error or warning samples with remaining count
examples: (T-22) snapshot with 2 error_samples -> Text `'! <sample1> (+1 more)'` in alert style; (T-23) snapshot with hostile `[red]\x1b[31mBAD[/]` sample -> sanitized literal text without MarkupError; (T-24) clean snapshot or error-bearing snapshot with empty error_samples -> None
module: s19_app/folio_plugin/screen.py

S19InspectorScreen._on_initial_load_complete
req: R-VH-012
in: int load_gen, ImageSnapshot? snapshot, str? error, tuple candidates, tuple initial_bins
out: None
func: applies loaded snapshot on UI thread and displays offending error or warning samples in status strip when no pending query run overrides it
examples: (T-25) snapshot with error_samples loaded without initial_query -> status strip displays leading error sample instead of generic Ready text
module: s19_app/folio_plugin/screen.py

S19InspectorScreen._on_a2l_load_complete
req: R-VH-012
in: int agen, A2LIndex? index, str? error
out: None
func: completes A2L attachment on UI thread while preserving offending snapshot error or warning samples in status strip when no query is active
examples: (T-32) error-bearing S19 with single auto-attached sibling `.a2l` and empty query -> status strip retains leading image error sample instead of overwriting with A2L attached
module: s19_app/folio_plugin/screen.py

build_mem_map_s19
req: R-VH-013
in: S19File s19, bool include_invalid=True
out: dict[int, int] mem_map
func: delegates to S19File.get_memory_map so valid bytes dominate corrupt-checksum bytes with legacy SimpleNamespace fallback
examples: (T-26) valid S1 0x1000=0xAA + corrupt S1 0x1000=0xFF -> `{0x1000: 0xAA}`; (T-27) SimpleNamespace stub with S1 records -> flattened address-to-byte map
module: s19_app/render/hexview.py

build_range_validity_s19
req: R-VH-013
in: S19File s19, list ranges
out: list[bool] validity
func: marks each range false iff it intersects s19 invalid_addresses using O(log I) binary search with legacy stub fallback
examples: (T-28) valid range `[0x1000, 0x1002)` and invalid range `[0x1002, 0x1003)` -> `[True, False]`
module: s19_app/render/hexview.py

build_range_validity_hex
req: R-VH-013
in: IntelHexFile hex_file, list ranges
out: list[bool] validity
func: marks only Intel HEX ranges intersecting invalid_addresses as false without blanketing unrelated valid ranges and preserves legacy stub fallback
examples: (T-29) HEX with valid 0x1000 and bad-checksum 0x2000 -> `[True, False]`; (T-30) HEX with valid 0x1000 and missing EOF -> `[True]`; (T-31) SimpleNamespace(get_errors=...) stub -> `[False, False]`
module: s19_app/render/hexview.py
