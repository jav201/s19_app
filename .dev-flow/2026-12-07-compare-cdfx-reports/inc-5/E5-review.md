# INC 5 — E5 Independent Code & Security Review Summary

- **Reviewer:** Independent read-only `research` subagent (`43d307a8`)
- **Initial verdict:** CONDITIONAL — 0 BLOCKER, 1 MAJOR (`F-E5-01` flash-safety design gap), 4 MINOR (`F-E5-02..05`), 2 `partial` test-oracle arms (`R-CDFX.2`, `R-CDFX.4`).
- **Post-fix verdict:** APPROVED — `F-E5-01` through `F-E5-05` and both `partial` arms fixed and re-verified (`35 passed`, `16/16 KILLED`, `codewire not read=0`, `tui_lint 0/0`).

## Findings & Resolutions

1. **`F-E5-01` [MAJOR, design-gap] — Embedded `STD_AXIS` breakpoints silently zero-fabricated when `mem_map is None` and CDFX omits `<SW-AXIS-CONTS>`:**
   - **Resolution:** Updated `inc-5/01-requirements.md` (`R-CDFX.8`) and `inc-5/codewire/graph.md` to require fail-closed blocking whenever a `CURVE`/`MAP` with embedded `STD_AXIS` (`has_points=True`) omits CDFX axis points and `mem_map` lacks the full record span. Implemented the flash-safety gate in `s19_app/tui/services/cdfx_import_service.py` (`_reconcile_one_instance`) and added regression test coverage for `CAL_RPM_CURVE_STD` without `<SW-AXIS-CONTS>` in `tests/test_cdfx_service.py`.
2. **`F-E5-02` [MINOR] — Add `O_NONBLOCK` to `os.open` flags in `_read_regular_file_bounded`:**
   - **Resolution:** Added `getattr(os, "O_NONBLOCK", 0)` in `s19_app/tui/services/cdfx_reader.py` to guard against FIFO swap races between `lstat` and `open`.
3. **`F-E5-03` [MINOR] — Dead branch in `_normalize_boolean_value` & duplicate-A2L refusal text:**
   - **Resolution:** Removed redundant `enum_texts` dead branch and preserved `definition.refusal` diagnostics (e.g. duplicate-symbol `A2L-DEF-NAME`) when `a2l_present` is True in `cdfx_import_service.py`.
4. **`F-E5-04` [MINOR] — `normalize_origin_path("a/b/.")` leaked `"b"` as basename + BiDi controls:**
   - **Resolution:** Checked `trailing_dot` before `PureWindowsPath` normalization and expanded `_strip_controls` to also strip BiDi/zero-width format controls (`U+200B..U+200F`, `U+202A..U+202E`, `U+2066..U+2069`, `U+FEFF`); added regression assertions in `tests/test_cdfx_service.py`.
5. **`F-E5-05` [MINOR] & `partial` arms (`R-CDFX.2`, `R-CDFX.4`) — Test hygiene:**
   - **Resolution:** Replaced vacuous `getattr(inst, "diagnostics", ())` with `inst.parse_diagnostic`, added asymmetric 2×3 `ROW_DIR` MAP encoding verification (`ASYM_MAP`), and added `max_depth` invalid-bound (`0`/`257`/`True`) + embedded-NUL path assertions (`R-CDFX.2`) so all 16/16 test cases remain genuinely `full`.
