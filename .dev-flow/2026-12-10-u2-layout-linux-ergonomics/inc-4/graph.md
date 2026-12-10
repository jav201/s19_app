# Code-Wire delta — Batch B U2 Inc 4 CRC `Select.NULL`, `.notify(markup=False)` & `flow_screens` `.set_class()` (`UX-12`, `UX-17` part 1)

Stage E2 (E3 rulings `R1`–`R5` folded). Base `feat/u2-layout-linux-ergonomics @ 8dcf915b2` (batch base `main @ a2188388c`). Source file budget: `4/4` (`s19_app/tui/crc_designer_view.py`, `s19_app/tui/capped_text_area.py`, `s19_app/tui/screens.py`, `s19_app/tui/flow_screens.py`).

**Shared interfaces & invariants preserved:**
- All DOM IDs, bindings, and `CrcDesignerPanel` `"Cannot compute"` text token stay intact.
- `FlowBuilderPanel._name_strip_class()` and `FlowExecutionPanel._name_strip_class()` remain intact for compose-time `classes=`.
- `SCREENS_MODULES_AT_BASE`, `S19TuiApp.BINDINGS`, `SCREEN_CONTAINER_IDS`, `_FOCUS_TARGETS`, and `TC-B100-09` (`0` new `S19TuiApp` `self.*` attrs) remain untouched.
- Pure CRLF preserved on `crc_designer_view.py` and `capped_text_area.py`; pure LF on `screens.py` and `flow_screens.py`.

## Nodes

crc_designer_view.select_null_and_warn_glyphs
req: R-U2.19, R-U2.22, R-U2.23
in: CrcDesignerPanel.on_select_changed, _verdict_text, _live_warnings_text
out: Empty #crc_preset_select selection skipped via Select.NULL; 1-cell "WARN" prefix replacing 2-cell U+26A0 on all 6 lines; 0E/0W on tui_lint --strict
func: In CrcDesignerPanel.on_select_changed (line 649), replace `value is not Select.BLANK` with `value is not Select.NULL` so clearing or null-selecting #crc_preset_select does not call preset_by_name("NoSelection()") (E3 R1/R3). In _verdict_text (line 904, plus docstrings 882 and 892) and _live_warnings_text (line 1027, plus docstrings 973 and 992), replace all 6 occurrences of the 2-cell glyph U+26A0 with "WARN" ("WARN Cannot compute: ..." and "WARN ..."), preserving "Cannot compute" (E3 R2). Preserve pure CRLF.
module: s19_app/tui/crc_designer_view.py
examples: (R-U2.19/1) Select.Changed(select, Select.NULL) makes 0 preset_by_name calls; _verdict_text ValueError returns "WARN Cannot compute: ..."

capped_text_area.notify_markup_false
req: R-U2.20, R-U2.22, R-U2.23
in: CappedTextArea.action_paste (line 225)
out: Empty-clipboard warning toast invoked with markup=False; 0E/0W on tui_lint --strict
func: Pass `markup=False` to `self.app.notify(_PASTE_FAIL_NOTIFICATION, severity="warning", timeout=6.0, markup=False)` in CappedTextArea.action_paste(). Preserve pure CRLF.
module: s19_app/tui/capped_text_area.py
examples: (R-U2.20/1) Empty-clipboard action_paste calls app.notify(..., markup=False)

screens.report_notify_markup_false
req: R-U2.20, R-U2.22, R-U2.23
in: ReportViewerScreen.on_button_pressed (line 3899)
out: Skipped-region toast invoked with markup=False; zero new imports; 0E/0W on tui_lint --strict across all of screens.py
func: Pass `markup=False` to `self.notify(f"{skipped} region line(s) skipped", markup=False)` in ReportViewerScreen.on_button_pressed(). Adds 0 imports (preserving SCREENS_MODULES_AT_BASE).
module: s19_app/tui/screens.py
examples: (R-U2.20/1) ReportViewerScreen with skipped>=1 calls notify(..., markup=False)

flow_screens.class_preserving_toggles
req: R-U2.21, R-U2.22, R-U2.23
in: FlowBuilderPanel._refresh_name_strip, FlowBuilderPanel._show_wiring_notice, FlowExecutionPanel._refresh_name_strip, FlowExecutionPanel._show_notice
out: All 4 .set_classes(...) calls replaced with .add_class()/.set_class() preserving existing classes (such as -textual-compact); 0E/0W on tui_lint --strict
func: In FlowBuilderPanel._refresh_name_strip (line 1584) and FlowExecutionPanel._refresh_name_strip (line 3023), replace `strip.set_classes(self._name_strip_class())` with `strip.add_class("flow-name-strip", "nowrap-ribbon")`, `strip.set_class(self._dirty, "sev-warning")`, and `strip.set_class(not self._dirty, "sev-neutral")` (leaving _name_strip_class() intact for compose-time classes=). In FlowBuilderPanel._show_wiring_notice (line 1992) and FlowExecutionPanel._show_notice (line 3450), replace `notice.set_classes("sev-warning")` with `notice.add_class("sev-warning")`.
module: s19_app/tui/flow_screens.py
examples: (R-U2.21/1) Pre-added -textual-compact class survives dirty/saved _refresh_name_strip and _show_wiring_notice/_show_notice updates on all 4 widgets
