# Inc 4 Requirements — CRC `Select.NULL`, `.notify(markup=False)` & `flow_screens` `.set_class()` (`UX-12`, `UX-17` part 1)

- **Batch:** `2026-12-10-u2-layout-linux-ergonomics`
- **Increment:** `inc-4`
- **User Story:** `US-U2-4`
- **US-U2-4:** As a maintainer running static and runtime TUI quality gates, I want the live Textual 8.2.8 `Select.BLANK` bug in CRC Designer fixed (`Select.NULL`), `.notify(..., markup=False)` enforced on dynamic notices, `.set_classes()` replaced with `.set_class()`, and all remaining 2-cell emoji glyphs (`⚠`/`☑`/`✖`) replaced with 1-cell safe alternatives so `tui_lint.py s19_app/tui` reports `0 errors, 0 warnings`.
- **Target Source Files (`4/4`):**
  - `s19_app/tui/crc_designer_view.py` *(preserve CRLF line endings)*
  - `s19_app/tui/capped_text_area.py` *(preserve CRLF line endings)*
  - `s19_app/tui/screens.py` *(LF; zero new imported modules)*
  - `s19_app/tui/flow_screens.py` *(LF)*
- **Shared Interfaces & Contracts Preserved:**
  - `CrcDesignerPanel` keeps all widget IDs, KAT verdict semantics (`"Cannot compute"` token preserved for `test_crc_designer_view.py:369`), and coverage warning messages unchanged aside from `⚠` → `WARN` (all 6 occurrences including docstrings, E3 `R2`) and `Select.BLANK` → `Select.NULL`.
  - `CappedTextArea.action_paste()` and `ReportViewerScreen.on_button_pressed()` keep identical notification text, severity, timeout, and message-dispatch semantics while passing `markup=False`.
  - `FlowBuilderPanel._name_strip_class()` and `FlowExecutionPanel._name_strip_class()` remain intact for compose-time `classes=`, while runtime updates preserve pre-existing classes (`-textual-compact`, custom classes) via `.add_class()` / `.set_class()`.
  - `SCREENS_MODULES_AT_BASE` (`LLR-173.6l`), `S19TuiApp.BINDINGS`, `SCREEN_CONTAINER_IDS`, `_FOCUS_TARGETS`, and `TC-B100-09` (`0` new `S19TuiApp` `self.*` attrs) remain untouched.
  - Registered legacy test updates:
    1. `tests/test_u2_inc2_linux_recents.py`: update lines `630-650` `screens.py` `tui_lint` check to `--strict`, `proc_scr.returncode == 0`, and `assert findings == []` (E3 `R5`) now that `screens.py` reaches `0E/0W`.
    2. `tests/test_id_registry.py`: bump measured `EXPECTED_SCANNED_TEST_FILES` `416 -> 417` for `tests/test_u2_inc4_static_gates_part1.py`.

## EARS Requirements

### R-U2.19 — Fix live Textual 8.2.8 `Select.BLANK` → `Select.NULL` bug and replace 2-cell `⚠` glyphs in `crc_designer_view.py`
- **Story:** `US-U2-4`
- **Pass threshold:** `3/3`
- **Negative control (`M19a` / `M19b`):** (`M19a`) Revert `Select.NULL` back to `Select.BLANK` at `crc_designer_view.py:649` so a `Select.Changed(select, Select.NULL)` event passes `"NoSelection()"` into `preset_by_name()` and fails `TUI-PY-03`; (`M19b`) restore `⚠` (`U+26A0`) in `_verdict_text()` or `_live_warnings_text()` so `TUI-GLYPH-01` fires.
- **Statement:** While `CrcDesignerPanel` handles `#crc_preset_select` selection changes and renders computation or coverage warnings (E3 `R1`), the system shall guard against empty selections using `Select.NULL` instead of `Select.BLANK` (skipping `preset_by_name` whenever `event.value is Select.NULL`) and replace all `⚠` (`U+26A0`) occurrences (lines `882, 892, 904, 973, 992, 1027` per E3 `R2`) with 1-cell `"WARN"` in `_verdict_text()` (`"WARN Cannot compute: ..."`) and `_live_warnings_text()` (`"WARN ..."`), preserving `"Cannot compute"` and passing `tui_lint.py --strict` with `0` errors and `0` warnings on `s19_app/tui/crc_designer_view.py`.

### R-U2.20 — Enforce `markup=False` on all remaining `.notify(...)` calls (`capped_text_area.py` and `screens.py`)
- **Story:** `US-U2-4`
- **Pass threshold:** `3/3`
- **Negative control (`M20a` / `M20b`):** (`M20a`) Omit `markup=False` from `self.app.notify(...)` in `CappedTextArea.action_paste()` so empty-clipboard notifications default to `markup=True` and fail `TUI-PY-02`; (`M20b`) omit `markup=False` from `self.notify(...)` in `ReportViewerScreen.on_button_pressed()` so skipped-region notifications default to `markup=True` and fail `TUI-PY-02`.
- **Statement:** When `CappedTextArea.action_paste()` notifies on an empty clipboard (`s19_app/tui/capped_text_area.py`) or `ReportViewerScreen.on_button_pressed()` notifies on skipped region lines (`s19_app/tui/screens.py`), the system shall pass `markup=False` to `.notify(...)` so toast text cannot be parsed as Rich markup, eliminating all `TUI-PY-02` findings across `s19_app/tui` (`0` remaining) while preserving `SCREENS_MODULES_AT_BASE`.

### R-U2.21 — Replace all `.set_classes(...)` calls in `flow_screens.py` with class-preserving `.add_class()` / `.set_class()`
- **Story:** `US-U2-4`
- **Pass threshold:** `3/3`
- **Negative control (`M21a` / `M21b`):** (`M21a`) Revert `_refresh_name_strip()` in `FlowBuilderPanel` or `FlowExecutionPanel` back to `.set_classes(...)` so an extra class such as `-textual-compact` on `#flow_name_strip` or `#fx_name_strip` is wiped on dirty/saved toggle; (`M21b`) revert `_show_wiring_notice()` or `_show_notice()` back to `.set_classes("sev-warning")` so existing classes on `#flow_wiring_notice` or `#fx_notice` are wiped when a notice appears.
- **Statement:** While `FlowBuilderPanel` (`_refresh_name_strip`, `_show_wiring_notice`) and `FlowExecutionPanel` (`_refresh_name_strip`, `_show_notice`) update status and ribbon classes in `s19_app/tui/flow_screens.py`, the system shall toggle `sev-warning` / `sev-neutral` and add `flow-name-strip` / `nowrap-ribbon` via `.add_class()` and `.set_class()` instead of `.set_classes()` so pre-existing classes (including `-textual-compact`) are preserved across every update and `tui_lint.py --strict` reports `0` errors and `0` warnings on `s19_app/tui/flow_screens.py`.

### R-U2.22 — Strict `0E/0W` on all four Inc 4 source files and verified repo-wide `tui_lint` reduction
- **Story:** `US-U2-4`
- **Pass threshold:** `3/3`
- **Negative control (`M22`):** Leave any `TUI-PY-03`, `TUI-PY-02`, `TUI-PY-01`, or `TUI-GLYPH-01` finding in any of the four Inc 4 source files so `tui_lint.py --strict` exits non-zero or repo-wide `TUI-PY-02`/`TUI-PY-03` count exceeds `0`.
- **Statement:** The system shall pass `tui_lint.py --strict` with `0` errors and `0` warnings across all four Inc 4 source files (`s19_app/tui/crc_designer_view.py`, `s19_app/tui/capped_text_area.py`, `s19_app/tui/screens.py`, `s19_app/tui/flow_screens.py`), bringing repo-wide `tui_lint.py s19_app/tui` to `0` `TUI-PY-03` errors, `0` `TUI-PY-02` errors, at most `1` remaining `TUI-PY-01` warning (`ab_diff.py`), and at most `14` remaining `TUI-GLYPH-01` errors (monotonic ratchet bounds per E3 `R4`, queued for Inc 5–6).

### R-U2.23 — CRLF/LF preservation, `4/4` source budget, `0` new `S19TuiApp` `self.*` attrs & `SCREENS_MODULES_AT_BASE`
- **Story:** `US-U2-4`
- **Pass threshold:** `3/3`
- **Negative control (`M23`):** Convert `crc_designer_view.py` or `capped_text_area.py` from CRLF to LF or add an unauthorized import to `screens.py`.
- **Statement:** The system shall preserve pure CRLF line endings on `s19_app/tui/crc_designer_view.py` and `s19_app/tui/capped_text_area.py`, pure LF line endings on `s19_app/tui/screens.py` and `s19_app/tui/flow_screens.py`, constrain Inc 4 source changes to `4/4` files, add zero new `S19TuiApp` `self.*` attributes, keep `s19_app/tui/screens.py` within `SCREENS_MODULES_AT_BASE`, and keep `tests/test_u2_inc2_linux_recents.py` and `tests/test_id_registry.py` (`EXPECTED_SCANNED_TEST_FILES = 417`) passing.
