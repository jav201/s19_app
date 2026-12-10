# E3 Design Review Rulings — Batch B U2 Inc 4 (`UX-12`, `UX-17` part 1)

- **Reviewer:** Independent `research` subagent (`9d851b17-645a-4e09-a0fc-023024dc9898`)
- **Verdict:** **GO WITH RULINGS** (`R1`–`R5`, all folded before E4)

| Ruling | Severity | Finding | Folded Resolution |
|---|---|---|---|
| `R1` | Mandatory | `01-requirements.md`, `02-test-cases.md`, and `graph.md` named `CrcDesignerView`, `_kat_verdict_text()`, and `_coverage_warnings_text()`; the live symbols in `crc_designer_view.py` are `CrcDesignerPanel` (`:285`), `_verdict_text()` (`:874`), and `_live_warnings_text()` (`:968`). | Corrected all 3 symbol names across `01-requirements.md`, `02-test-cases.md`, and `graph.md`. |
| `R2` | Mandatory | `crc_designer_view.py` contains 3 additional docstring lines with `⚠` (`882`, `973`, `992`) beyond lines `892`, `904`, `1027`; raw-source `"\u26a0" not in src` needs all 6 lines updated. | Update `⚠` → `WARN` on all 6 lines (`882, 892, 904, 973, 992, 1027`) of `s19_app/tui/crc_designer_view.py`. |
| `R3` | Mandatory | `crc_designer_view.py:105` imports `preset_by_name` by value and `#crc_preset_select` has `allow_blank=False` (`:378`). | Monkeypatch `s19_app.tui.crc_designer_view.preset_by_name` and dispatch `Select.Changed(select, Select.NULL)` directly in `test_r_u2_19`. |
| `R4` | Mandatory | Pinning `== 1` `TUI-PY-01` / `== 14` `TUI-GLYPH-01` in `test_r_u2_22` would self-break when Inc 5–6 drive them to `0`; external `tui_lint.py` needs CI-safe skip. | Assert exact `== 0` for `TUI-PY-03`, `TUI-PY-02`, and all 4 Inc 4 files (`--strict`), monotonic ratchet bounds `<= 1` `TUI-PY-01` / `<= 14` `TUI-GLYPH-01`, and `if not TUI_LINT.is_file(): pytest.skip(...)`. |
| `R5` | Legacy Hygiene | When updating `tests/test_u2_inc2_linux_recents.py:650` to `assert findings == []`, also update line `630` comment and pass `--strict` + assert `proc_scr.returncode == 0`. | Updated `01-requirements.md` and `tests/test_u2_inc2_linux_recents.py:630-650` accordingly. |
