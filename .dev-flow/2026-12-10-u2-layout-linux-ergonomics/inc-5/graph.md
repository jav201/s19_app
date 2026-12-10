# Code-Wire delta — Batch B U2 Inc 5 `ab_diff` `.set_class()` & 1-Cell Warning Glyphs (`UX-17` part 2)

Stage E2 (E3 rulings `R1`–`R5` folded). Base `feat/u2-layout-linux-ergonomics @ e172cfc05` (batch base `main @ a2188388c`). Source file budget: `4/4` (`s19_app/tui/screens_directionb/ab_diff.py`, `s19_app/tui/app/shared.py`, `s19_app/tui/app/workspace_view.py`, `s19_app/tui/issues_view.py`).

**Shared interfaces & invariants preserved:**
- `AbDiffPanel.set_status(message, css_class="sev-info")` keeps its signature and `#diff_status` `markup=False` sink; toggles only the five canonical `sev-*` classes via `.set_class()` and scrubs `message` via already-imported `safe_text(message).plain` (E3 `R3`).
- `_MAC_GLYPH_OUT_OF_IMAGE` keeps its `tuple[str, str]` type and frozen `"orange3"` style; propagates automatically to `mac_view._mac_status_glyph()` and `shell._MAC_COPY_GLYPHS`.
- `build_loader_facts_text()` keeps its signature, `YELLOW`/`VALUE`/`RED`/`CYAN` styles, and `Text.append` C-17 safety.
- `_SEVERITY_GLYPH` stays closed over `SEVERITY_ORDER` (`ERROR: "✗"`, `WARNING: "!"`, `INFO: "•"`) and keeps `IssueGroupHeader.severity_label` / `.issue_count` unchanged.
- Pure CRLF preserved on all four Inc 5 source files; `0` new `S19TuiApp` `self.*` attributes; `SCREENS_MODULES_AT_BASE` untouched.

## Nodes

ab_diff.set_status_class_preserving
req: R-U2.24, R-U2.28
in: AbDiffPanel.set_status (line 806)
out: Five sev-* classes toggled mutually exclusively via .set_class() while preserving unrelated classes (-textual-compact), with control bytes scrubbed via safe_text(message).plain; 0 TUI-PY-01 findings repo-wide
func: In AbDiffPanel.set_status(), replace `status.set_classes(css_class)` and `status.update(message)` with `for cls in ("sev-info", "sev-ok", "sev-warning", "sev-error", "sev-neutral"): status.set_class(cls == css_class, cls)` and `status.update(safe_text(message).plain)` (safe_text already imported at line 15, E3 R3), matching sibling A2lComparePanel.set_status and MacComparePanel.set_status. Preserve pure CRLF.
module: s19_app/tui/screens_directionb/ab_diff.py
examples: (R-U2.24/1) Cycling set_status across sev-error -> sev-ok -> sev-warning -> sev-neutral -> 1-arg default sev-info preserves -textual-compact, leaves strictly one sev-* class active, and scrubs C0/C1 escapes

shared.mac_out_of_image_bang_glyph
req: R-U2.25, R-U2.28
in: _MAC_GLYPH_OUT_OF_IMAGE (line 259) and comment (line 254)
out: 1-cell "!" with frozen "orange3" style replacing 2-cell U+26A0; propagated to mac_view and shell._MAC_COPY_GLYPHS; 0E/0W on tui_lint --strict
func: Change `_MAC_GLYPH_OUT_OF_IMAGE: tuple[str, str] = ("!", "orange3")` at line 259 and update the adjacent comment at line 254 from `⚠` to `!`. Preserve pure CRLF.
module: s19_app/tui/app/shared.py
examples: (R-U2.25/1) _MAC_GLYPH_OUT_OF_IMAGE == ("!", "orange3") and "!" in _MAC_COPY_GLYPHS with 0 U+26A0 in shared.py

workspace_view.loader_facts_bang_glyph
req: R-U2.26, R-U2.28
in: build_loader_facts_text (line 168) and docstrings (lines 127, 159, 161, 365)
out: 1-cell "!{ooo_count} OOO" segment replacing 2-cell U+26A0 while preserving YELLOW/VALUE conditional styling; 0E/0W on tui_lint --strict
func: In build_loader_facts_text() (line 168), change `text.append(f"⚠{ooo_count} OOO", style=YELLOW if ooo_count else VALUE)` to `text.append(f"!{ooo_count} OOO", style=YELLOW if ooo_count else VALUE)` and update all 4 docstring examples/summaries (lines 127, 159, 161, 365) from `⚠` to `!`. Preserve pure CRLF.
module: s19_app/tui/app/workspace_view.py
examples: (R-U2.26/1) build_loader_facts_text(0, 4, 0x0).plain == "Loader 0 err · !4 OOO · Entry 0x00000000"

issues_view.warning_severity_bang_glyph
req: R-U2.27, R-U2.28
in: _SEVERITY_GLYPH[ValidationSeverity.WARNING] (line 75)
out: 1-cell "!" replacing 2-cell U+26A0 in Issues group header ("! WARNINGS  (n)"); 0E/0W on tui_lint --strict
func: In _SEVERITY_GLYPH (line 75), replace `ValidationSeverity.WARNING: "⚠"` with `ValidationSeverity.WARNING: "!"`, keeping ERROR="✗", INFO="•", and SEVERITY_ORDER closure intact. Preserve pure CRLF.
module: s19_app/tui/issues_view.py
examples: (R-U2.27/1) IssueGroupHeader(ValidationSeverity.WARNING, 3) renders "! WARNINGS  (3)" with 0 U+26A0 in issues_view.py
