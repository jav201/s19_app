# E3 Design Review Rulings — Batch B U2 Inc 3 (`UX-10`, `UX-15`)

- **Reviewer:** Independent `research` subagent (`45d97755-e5b9-423a-8354-64b64c752f7d`)
- **Verdict:** **GO WITH RULINGS** (`R1`–`R5`, all folded before E4)

| Ruling | Severity | Finding | Folded Resolution |
|---|---|---|---|
| `R1` | HIGH | Stock `Input.DEFAULT_CSS` `.input--placeholder { color: $text-disabled; }` drops to `CR = 2.34:1 < 3.0:1` (`TUI-RUN-VIS-01` FAIL) on disabled read-only rows in Patch Editor V2, and `placeholder` must stay aligned with `lbl1` even during `_v2_base_error`. | Add `#patch_sheet_input > .input--placeholder { color: $text-muted; }` to `StagingSheet.DEFAULT_CSS` (`CR >= 6.5:1` across unfocused/focused/disabled, `0` raw hex, `0E/0W` on `tui_lint`) and sync `self._input.placeholder` in `_paint_v2_pane()` outside the `if self._v2_base_error is None:` block. |
| `R2` | MEDIUM | `01-requirements.md` and `02-test-cases.md` misnamed the legacy test as `test_tc005`; the actual test is `tests/test_tui_commandbar.py::test_tc008_slash_focuses_find_from_every_screen`. | Corrected the function name in `01-requirements.md` and `02-test-cases.md`. |
| `R3` | MEDIUM | `#patch_param_filter` `Escape` release arm in `navigation.py` should match the existing `_FIND_GOTO_INPUT_IDS` arm's `_focus_needs_rehome`, `target.screen.set_focus(target)`, `_note_focus_landing(target)`, and `self.set_focus(None)` fallback. | Updated `graph.md` and `R-U2.13` to enforce full landing-guard parity when releasing `#patch_param_filter`. |
| `R4` | LOW | `safe_text(hint)` returns `rich.text.Text` (not `str`), and clicks on the empty-hint row should explicitly carry `meta={"out_of_bounds": True}` for `_CopyRowTable.on_click`. | Clip `f"  {safe_text(hint).plain}"` and set `Style(color=DGRAY, bgcolor=self.rich_style.bgcolor, meta={"out_of_bounds": True})` in `_CopyRowTable.render_line()`. |
| `R5` | LOW | At `80×24`, `#mac_records_list` measures `width=1` (`#mac_hex_pane { min-width: 82; }`), so `_clip_to_cells(..., 1)` produces `"…"` with `0` `GEO-02`/`VIS-01`. | Assert full MAC hint wording at `136×48`, clipped A2L hint at both `136×48` & `80×24`, and clipped `0` `GEO-02`/`VIS-01` for MAC at `80×24`. |
