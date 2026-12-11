# Inc 5 Requirements — `ab_diff` `.set_class()` & 1-Cell Warning Glyphs in MAC, Workspace & Issues (`UX-17` part 2)

- **Batch:** `2026-12-10-u2-layout-linux-ergonomics`
- **Increment:** `inc-5`
- **User Story:** `US-U2-4`
- **US-U2-4:** As a maintainer running static and runtime TUI quality gates, I want the live Textual 8.2.8 `Select.BLANK` bug in CRC Designer fixed (`Select.NULL`), `.notify(..., markup=False)` enforced on dynamic notices, `.set_classes()` replaced with `.set_class()`, and all remaining 2-cell emoji glyphs (`⚠`/`☑`/`✖`) replaced with 1-cell safe alternatives so `tui_lint.py s19_app/tui` reports `0 errors, 0 warnings`.
- **Target Source Files (`4/4`):**
  - `s19_app/tui/screens_directionb/ab_diff.py` *(preserve CRLF line endings; comments at lines 39/59/171 are non-rendered spec notes untouched by `tui_lint`)*
  - `s19_app/tui/app/shared.py` *(preserve CRLF line endings)*
  - `s19_app/tui/app/workspace_view.py` *(preserve CRLF line endings)*
  - `s19_app/tui/issues_view.py` *(preserve CRLF line endings)*
- **Shared Interfaces & Contracts Preserved:**
  - `AbDiffPanel.set_status(message, css_class="sev-info")` keeps its signature, default `"sev-info"`, and `markup=False` `#diff_status` widget intact while adopting the sibling `A2lComparePanel.set_status` / `MacComparePanel.set_status` 5-class `.set_class(cls == css_class, cls)` toggle loop over `("sev-info", "sev-ok", "sev-warning", "sev-error", "sev-neutral")` and control-byte scrubbing via already-imported `safe_text(message).plain` (E3 `R3`, 0 new imports).
  - `_MAC_GLYPH_OUT_OF_IMAGE` keeps its `tuple[str, str]` shape and frozen `"orange3"` Rich style (`test_tui_patch_json.py` hue census); switching its glyph from `"⚠"` to 1-cell `"!"` propagates automatically to `mac_view._mac_status_glyph()` and `shell._MAC_COPY_GLYPHS` (right-click MAC row copy stripping).
  - `build_loader_facts_text()` keeps its signature, `Loader N err · !K OOO · Entry <hex-or-—>` layout, `YELLOW`/`VALUE`/`RED`/`CYAN` styling, and C-17 `Text.append` construction.
  - `_SEVERITY_GLYPH` keeps closure over `SEVERITY_ORDER` (`ERROR: "✗"`, `WARNING: "!"`, `INFO: "•"`), and `IssueGroupHeader.severity_label` / `.issue_count` stay unchanged.
  - `S19TuiApp.BINDINGS`, `SCREEN_CONTAINER_IDS`, `_FOCUS_TARGETS`, `TC-B100-09` (`0` new `S19TuiApp` `self.*` attrs), and `SCREENS_MODULES_AT_BASE` remain untouched.
  - Registered legacy test updates (reconciling old 2-cell `"⚠"` pins & Inc 3 `shared.py` lint exception; E3 `R5`: preserve pure CRLF on `#1–#6` and pure LF on `#7–#8`):
    1. `tests/test_b103_copy_views.py` (lines 555, 560, 562 — pure CRLF): `"⚠ Curve_ExternalAxis"` / `"⚠ "` → `"! Curve_ExternalAxis"` / `"! "`.
    2. `tests/test_tui_mac_coverage.py` (lines 9, 127, 140, 141 — pure CRLF): `p.startswith("⚠")` and doc comments → `"!"`.
    3. `tests/test_tui_workspace_insight.py` (lines 14, 18, 169, 185, 252, 285 — pure CRLF): `"⚠4 OOO"` → `"!4 OOO"` and `"⚠0 OOO"` → `"!0 OOO"`.
    4. `tests/test_tui_issues_view.py` (lines 365, 371, 564 — pure CRLF): `WARNING` / `"WARNINGS"` glyph `"⚠"` → `"!"`.
    5. `tests/test_b101_issues_severity_view.py` (line 41 — pure CRLF): `HDR_WARNINGS = "! WARNINGS  ({n})"`.
    6. `tests/test_b101_inc11_acceptance.py` (lines 241, 263 — pure CRLF): `"⚠ WARNINGS  (...)"` → `"! WARNINGS  (...)"`.
    7. `tests/test_u2_inc3_patch_empty_hints.py` (lines 700–710 — pure LF): upgrade `shared.py` `tui_lint` gate to `--strict`, `proc_shared.returncode == 0`, and `assert findings == []`.
    8. `tests/test_id_registry.py` (line 291 — pure LF): bump measured `EXPECTED_SCANNED_TEST_FILES` `417 -> 418` for `tests/test_u2_inc5_static_gates_part2.py`.
  - **Advisory SVG Snapshot Drift Note (E3 `R2`):** Four committed baselines under `tests/__snapshots__/test_tui_snapshot/` (`issues-comfortable`, `issues-compact`, `workspace-comfortable`, `workspace-compact`) render `⚠` from `issues_view.py:75` and `workspace_view.py:168` (`continue-on-error: true` in `.github/workflows/tui-ci.yml:133`, skipped locally). Per `snapshot-regen.yml` policy, do not regenerate SVGs locally; defer canonical-CI regeneration until post-Inc-6 (when `rail.py:89` `☑` updates all 29 snapshots). *(Note: `s19_app/tui/app/mac_view.py:943` carries a non-rendered docstring `⚠` outside the `4/4` budget and `tui_lint`.)*

## EARS Requirements

### R-U2.24 — Replace `.set_classes(...)` in `AbDiffPanel.set_status()` with class-preserving `.set_class()` (`0` `TUI-PY-01` repo-wide)
- **Story:** `US-U2-4`
- **Pass threshold:** `3/3`
- **Negative control (`M24a` / `M24b` / `M24c`):** (`M24a`) Revert `AbDiffPanel.set_status()` (`s19_app/tui/screens_directionb/ab_diff.py:806`) back to `status.set_classes(css_class)` so a pre-existing class such as `-textual-compact` on `#diff_status` is wiped and `TUI-PY-01` fires; (`M24b`) replace the 5-class loop with `status.add_class(css_class)` so switching from `"sev-error"` to `"sev-ok"` leaves stale `"sev-error"` active on `#diff_status`; (`M24c`) drop `safe_text(...).plain` so raw `\x1b` control bytes pass verbatim into `#diff_status` (E3 `R3`).
- **Statement:** When `AbDiffPanel.set_status(message, css_class)` updates `#diff_status` in `s19_app/tui/screens_directionb/ab_diff.py`, the system shall toggle the five canonical severity classes `("sev-info", "sev-ok", "sev-warning", "sev-error", "sev-neutral")` via `status.set_class(cls == css_class, cls)` instead of `status.set_classes(css_class)` and scrub `message` via `safe_text(message).plain` (E3 `R3`) so pre-existing classes (including `-textual-compact`) are preserved, stale `sev-*` classes are cleared, C0/C1 control escapes are neutralized, and the final `TUI-PY-01` warning across `s19_app/tui` is eliminated (`0` remaining).

### R-U2.25 — Replace 2-cell `⚠` with 1-cell `!` in `_MAC_GLYPH_OUT_OF_IMAGE` (`s19_app/tui/app/shared.py`)
- **Story:** `US-U2-4`
- **Pass threshold:** `3/3`
- **Negative control (`M25`):** Restore `_MAC_GLYPH_OUT_OF_IMAGE = ("⚠", "orange3")` in `s19_app/tui/app/shared.py:259` so MAC out-of-image rows render a 2-cell `U+26A0` glyph and `TUI-GLYPH-01` fires.
- **Statement:** While `s19_app/tui/app/shared.py` defines `_MAC_GLYPH_OUT_OF_IMAGE` for parse-OK out-of-image MAC records (and propagates it to `mac_view._mac_status_glyph()` and `shell._MAC_COPY_GLYPHS`), the system shall set `_MAC_GLYPH_OUT_OF_IMAGE = ("!", "orange3")` (and update its adjacent doc comment at line 254), removing all `U+26A0` occurrences from `s19_app/tui/app/shared.py`, keeping `"orange3"` unchanged, preserving right-click MAC name stripping without the `"! "` prefix, and passing `tui_lint.py --strict` with `0` errors and `0` warnings.

### R-U2.26 — Replace 2-cell `⚠` with 1-cell `!` in `build_loader_facts_text()` (`s19_app/tui/app/workspace_view.py`)
- **Story:** `US-U2-4`
- **Pass threshold:** `3/3`
- **Negative control (`M26`):** Restore `f"⚠{ooo_count} OOO"` in `s19_app/tui/app/workspace_view.py:168` so Workspace `#ws_stats` renders a 2-cell `U+26A0` glyph and `TUI-GLYPH-01` fires.
- **Statement:** When `build_loader_facts_text(error_count, ooo_count, entry_point)` formats the Workspace loader-facts strip in `s19_app/tui/app/workspace_view.py`, the system shall render the out-of-order segment as `f"!{ooo_count} OOO"` with style `YELLOW if ooo_count else VALUE` (and update docstrings at lines `127, 159, 161, 365`), removing all `U+26A0` occurrences from `s19_app/tui/app/workspace_view.py` and passing `tui_lint.py --strict` with `0` errors and `0` warnings.

### R-U2.27 — Replace 2-cell `⚠` with 1-cell `!` in `_SEVERITY_GLYPH[ValidationSeverity.WARNING]` (`s19_app/tui/issues_view.py`)
- **Story:** `US-U2-4`
- **Pass threshold:** `3/3`
- **Negative control (`M27`):** Restore `ValidationSeverity.WARNING: "⚠"` in `s19_app/tui/issues_view.py:75` so Issues group headers render a 2-cell `U+26A0` glyph and `TUI-GLYPH-01` fires.
- **Statement:** While `s19_app/tui/issues_view.py` maps `SEVERITY_ORDER` to group-header glyphs in `_SEVERITY_GLYPH`, the system shall map `ValidationSeverity.WARNING` to 1-cell `"!"` so `IssueGroupHeader(ValidationSeverity.WARNING, n)` renders `"! WARNINGS  (n)"`, keeping `ERROR -> "✗"`, `INFO -> "•"`, `set(_SEVERITY_GLYPH) == set(SEVERITY_ORDER)`, zero `U+26A0` occurrences in `s19_app/tui/issues_view.py`, and `tui_lint.py --strict` at `0` errors and `0` warnings.

### R-U2.28 — Strict `0E/0W` on Inc 5 files, repo-wide ratchet (`0W / <= 11E`), pure CRLF & reconciled gates
- **Story:** `US-U2-4`
- **Pass threshold:** `3/3`
- **Negative control (`M28a` / `M28b`):** (`M28a`) Leave any `TUI-PY-01` or `TUI-GLYPH-01` finding in the four Inc 5 source files so `tui_lint.py --strict` exits non-zero or repo-wide `TUI-PY-01 > 0` / `TUI-GLYPH-01 > 11`; (`M28b`) convert any of the four Inc 5 source files from CRLF to LF.
- **Statement:** The system shall pass `tui_lint.py --strict` with `0` errors and `0` warnings across all four Inc 5 source files (`ab_diff.py`, `shared.py`, `workspace_view.py`, `issues_view.py`), bringing repo-wide `tui_lint.py s19_app/tui` to `0` warnings of any rule (`[f for f in findings if f.get("severity") == "warn"] == []`, E3 `R1`), `0` findings outside `TUI-GLYPH-01` (`0` `TUI-PY-03`, `0` `TUI-PY-02`, `0` `TUI-PY-01`), and at most `11` `TUI-GLYPH-01` errors (queued for Inc 6), preserve pure CRLF line endings on all four Inc 5 source files (verified unconditionally even when `tui_lint.py` is absent, E3 `R1`), stay within `4/4` source files with `0` new `S19TuiApp` `self.*` attributes, and keep `tests/test_u2_inc3_patch_empty_hints.py` (upgraded `shared.py` strict gate) and `tests/test_id_registry.py` (`EXPECTED_SCANNED_TEST_FILES = 418`) passing.
