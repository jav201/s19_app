# INC 2a — Test Cases (`02-test-cases.md`)

| Case | Example and discriminating expectation | Test node | Coverage |
|---|---|---|---|
| R-MAC-CMP.1/1 | Two `.mac` files exercising all 6 classes → exact counts `{parse_error:2, moved:3, alias_changed:1, removed:1, added:1, unchanged:1}` sorted by `MAC_STATUS_ORDER` | `tests/test_mac_compare_service.py::test_compare_mac_classifies_all_states_and_orders_by_triage_risk` | full |
| R-MAC-CMP.2/1 | `MOVED_UP` (`0x80040100 -> 0x80040140`) yields `+0x40`, `MOVED_DOWN` (`0x80040200 -> 0x800401E0`) yields `-0x20` | `tests/test_mac_compare_service.py::test_compare_mac_classifies_all_states_and_orders_by_triage_risk` | full |
| R-MAC-CMP.3/1 | `DUP_TAG` declared twice in MAC A → `mac_a.duplicate_names == ("DUP_TAG",)` and diagnostic cites `DUP_TAG` | `tests/test_mac_compare_service.py::test_compare_mac_flags_duplicate_names_within_single_file` | full |
| R-MAC-CMP.4/1 | `FUEL_GAIN` vs A2L `0x80040008` + image range `0x80040000..0x80041000` vs `ORPHAN_TAG` at `0x90000000` → exact `in_a2l`, `in_mem_a/b`, and A2L mismatch note | `tests/test_mac_compare_service.py::test_compare_mac_cross_checks_a2l_and_memory_ranges` | full |
| R-MAC-CMP.5/1 | Missing MAC B, identical `mac_a`/`mac_a`, and raising parser → all return `refused=True` with explicit diagnostic | `tests/test_mac_compare_service.py::test_compare_mac_refuses_missing_and_same_file_and_parser_error` | full |
| R-MAC-CMP.6/1 | 220-row MAC diff written twice at same UTC second + HTML → all 220 tags present, `-01` counter allocated, `list_mac_diff_reports` newest-first, zero `<script>`/external URLs | `tests/test_mac_compare_service.py::test_mac_diff_reports_complete_and_no_overwrite_and_listing_order` | full |
| R-MAC-CMP.7/1 | Empty dest, non-existent dest, and refused comparison → all return `refused=True` and `path is None` | `tests/test_mac_compare_service.py::test_mac_diff_reports_refuse_invalid_dest_and_refused_compare` | full |
| R-MAC-CMP.8/1 | Hostile line `<script>alert("xss")</script>\|[link](http://evil.example)\`\`\`=0x10` → escaped cleanly in both MD and HTML | `tests/test_mac_compare_service.py::test_mac_diff_reports_escape_hostile_markdown_and_html_payloads` | full |
