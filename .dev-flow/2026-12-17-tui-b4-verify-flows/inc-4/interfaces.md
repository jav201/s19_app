# Shared Interfaces — Batch 4, Increment 4 (US-TB4-4)

## 1. `s19_app/tui/window_help.py`
- `WINDOW_KEYS["crc_designer"]`:
  ```python
  (
      KeyEntry("alt+s", owner="#crc_designer_panel"),
      KeyEntry("alt+l", owner="#crc_designer_panel"),
      KeyEntry("left_square_bracket", owner="#crc_designer_panel"),
      KeyEntry("right_square_bracket", owner="#crc_designer_panel"),
  )
  ```
- Consumed automatically by `KeyRow` (bottom KeyBar row 2) and `WindowHelpScreen` (`?` Help modal keys block). Zero hex literals in `window_help.py` (`TC-B97-68`). `WINDOW_HELP_SECTIONS["crc_designer"]` steps remain unchanged.

## 2. `s19_app/tui/crc_designer_view.py`
- `CrcDesignerPanel.BINDINGS`: 4 class-level owned `Binding(..., show=False)` entries with non-empty descriptions matching `WINDOW_KEYS["crc_designer"]` in exact order:
  - `Binding("alt+s", "save_template", "Save template", show=False)`
  - `Binding("alt+l", "load_template", "Load template", show=False)`
  - `Binding("left_square_bracket", "prev_preset", "Preset -", show=False)`
  - `Binding("right_square_bracket", "next_preset", "Preset +", show=False)`
- `CrcDesignerPanel.check_action(action, parameters) -> Optional[bool]`: gates the 4 bindings on `self._is_visible_active()` so hidden/modal-covered CRC Designer never swallows `]` from `S19TuiApp`.
- `_RECOMPUTE_SURFACE_IDS`: extended with `"crc_form_status"` (7 `markup=False` `Static` surfaces total, resolved first in `_recompute()` before badge sync so `AT-219` Clause 1 and Clause 2 pass verbatim).
- `_CoverageRun.stored_image_span: Optional[tuple[Optional[int], ...]] = None`: immutable read-only per-byte snapshot (`1 <= len <= 8`, matching `_build_target`'s `store_width` bound) read via `mem_map.get(addr)` from one local `mem_map` ref inside `_compute_coverage` without mutating `mem_map` or retaining `mem_map` on `self` (US-V8, E3 SEC-4).
- `#crc_refin_state` & `#crc_refout_state`: `markup=False` `Static` 2-channel `[on]`/`[off]` badges beside real `Switch` widgets (`#crc_field_refin`, `#crc_field_refout`) inside `#crc_reflection_row`, preserving `AT-213`, `AT-214`, `TC-510` (`row.query(Label) == ["Reflection", "in", "out"]`), and `TC-514`.
- All 6 `Select` widgets keep their exact IDs and `Select` type with `compact=True`.

## 3. Standing Test Audit & Reconciliations (tests only, 0 source-budget impact)
- `tests/test_b97_key_bar.py`: move `"crc_designer"` from `DERIVED_EMPTY` (which becomes `()`) into `DERIVED_GUARDS` with its 4 `CrcDesignerPanel.BINDINGS` guard tuples, and update line 1493 (`out["crc_designer"][0][1]`) to assert `_tag("crc_designer")` plus the 4 CRC KeyBar chips.
- `tests/test_b101_help_legend_docs.py`: update line 567 `without == ["flow", "reports"]` because CRC Designer now owns 4 real KeyBar/Help bindings.
- `tests/test_crc_designer_view.py`: audited lines 1–1952 — zero tests assert `"Store endianness"` or expect `"Invalid parameters:"` on preview/verdict/window; `AT-213`, `AT-214`, `AT-215`, `AT-219`, `TC-510..514`, and all coverage/Load/Save/C-17 tests run unmodified in `inc-4/evidence/suite_runner.py`.
- `tests/test_b101_shown_widgets.py`: run unmodified in `inc-4/evidence/suite_runner.py` to verify `#crc_form_status.hidden` and `#crc_refin_state`/`#crc_refout_state` compatibility.
