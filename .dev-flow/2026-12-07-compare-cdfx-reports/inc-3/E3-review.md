# E3 Code-Free Design & Security Review — INC 3

Independent reviewer pass (`baf205cc-98d7-405a-a6cf-6dc41b6a604b`): **CHANGES REQUIRED — 3 BLOCKER (`F1`–`F3`), 5 MAJOR (`F4`–`F8`), 1 MINOR (`F9`)**.

- **F1 (`design-gap`, BLOCKER):** Signature/return-type drift between `interfaces.md` §2 (`dest_dir`, `MacDiffReportOutcome`) and `artifact_diff_report_service.py` (`*, project_dir=None, dest_input=None, clock=_utc_now -> ArtifactReportOutcome`).
- **F2 (`design-gap`, BLOCKER):** `A2lCompareResult`/`A2lFileRef`/`A2lCompareRow` contract mismatch vs `interfaces.md` §4 & Inc 4 A3 dual mirror (`attrs_a`/`attrs_b` missing from `01-requirements.md`, `02-test-cases.md`, `graph.md`; key identity between `changed_fields` and `attrs_a`/`attrs_b` unspecified).
- **F3 (`design-gap`, BLOCKER):** `R-A2L-CMP.11` planned negative control mutates `row.name`, while `R-A2L-CMP.11/1` only put hostile content in description/unit (vacuous survivor under `C-40`).
- **F4 (`design-gap`, MAJOR):** `_extract_axis_pts_symbols` dropped `InputQuantity`, `MaxAxisPoints`, `LowerLimit`, `UpperLimit`, falsely marking `ASAM.C.AXIS_PTS.UBYTE_8` unchanged between V161 and V171.
- **F5 (`design-gap`, MAJOR):** Path/security gaps: `S_ISREG` needed before size check (prevents `/dev/zero`/FIFO hang), `DEFAULT_A2L_MAX_BYTES` constant + boundary + pre-read spy needed, explicit symlink policy needed, and silent non-raising fatal parser refusal (UTF-16/NUL binary in `a2l.py`) must be caught.
- **F6 (`impl` + `design-gap`, MAJOR):** `_esc()` in `artifact_diff_report_service.py` omitted `markdown_safety._normalise` (BiDi RLO/ZWSP/surrogates passed into HTML); `_resolve_report_destination` should catch `(OSError, ValueError, RuntimeError)`; `_next_report_filename` should check `is_symlink()`.
- **F7 (`design-gap`, MAJOR):** Attribute count drift (15 vs 19), mixed non-breaking precedence (`breaking > address > limits > meta`), `unit` fallback to `COMPU_METHOD`, and `0x0` falsy-int guard for `addr_min`/`addr_max`.
- **F8 (`design-gap`, MAJOR):** V161→V171 has `removed == 0` blocks (`C-55`); `_diff_a2l_blocks` must use frozen `extract_memory_segments(parsed["sections"])` and test `added`/`removed`/`changed` across all 4 block kinds via synthetic pair.
- **F9 (`design-gap`, MINOR):** Pin `str | Path` + defaults + injectable `resolver`/`parser`/`allow_same_file`, exact V161→V171 thresholds, and helper edges in `graph.md`.
