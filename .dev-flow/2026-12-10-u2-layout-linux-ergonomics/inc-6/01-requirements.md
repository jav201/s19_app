# Inc 6 Requirements — Final 1-Cell Glyphs (`legend`, `rail`, `segment_split_view`, `flow_report_service`) → Repo-Wide `tui_lint --strict` `0E/0W` (`UX-17` part 3)

- **Batch:** `2026-12-10-u2-layout-linux-ergonomics`
- **Increment:** `inc-6`
- **User Story:** `US-U2-4`
- **US-U2-4:** As a maintainer running static and runtime TUI quality gates, I want the live Textual 8.2.8 `Select.BLANK` bug in CRC Designer fixed (`Select.NULL`), `.notify(..., markup=False)` enforced on dynamic notices, `.set_classes()` replaced with `.set_class()`, and all remaining 2-cell emoji glyphs (`⚠`/`☑`/`✖`) replaced with 1-cell safe alternatives so `tui_lint.py s19_app/tui` reports `0 errors, 0 warnings`.
- **Target Source Files (`4/4`):**
  - `s19_app/tui/legend.py` *(preserve pure CRLF line endings)*
  - `s19_app/tui/rail.py` *(preserve pure CRLF line endings)*
  - `s19_app/tui/segment_split_view.py` *(preserve pure CRLF line endings)*
  - `s19_app/tui/services/flow_report_service.py` *(preserve pure LF line endings)*
- **Shared Interfaces & Contracts Preserved:**
  - `legend.py` keeps all `LegendLine` roles (`ROLE_LINE`, `ROLE_CAPTION`, `ROLE_WARNING_SAMPLE`), card keys (`workspace`, `mac`, `issues`), and AMD-7 / AMD-11 orange3 reconciliation copy intact while aligning every warning example glyph with Inc 5's live screens (`"!"`).
  - `rail.py` keeps `RAIL_ENTRIES` order, length (`10`), `ascii_glyph == "C"`, and `label == "Checks"` intact while switching `checks.glyph` from 2-cell `"☑"` (`U+2611`) to 1-cell `"▪"` (`U+25AA`), matching `s19_app/tui/top_menu.py:126` (`NavScreen("checks", "▪", ...)`) and keeping all 12 `RAIL_ENTRIES_B94` Unicode glyphs pairwise distinct (avoiding collision with `check_editor`'s `"✓"`).
  - `segment_split_view.py` keeps `SplitJoinWindow._state_text(plan)` return shape `(Text, bool)`, conflict > guard > empty > ready priority order, `S_WARN_B` / `S_DIM` styles, two-step confirm boolean flags (`False`, `True`, `True`, `False`), `"GUARD"` token, and 26-cell compact floor fit.
  - `flow_report_service.py` keeps `_STATUS_GLYPH` closed over the 5 `BLOCK_STATUS_*` constants (`●`, `◈`, `✗`, `○`, `◌`), aligning `BLOCK_STATUS_ERROR` with `flow_screens.py:402-405` (`"✗"`, `U+2717`, E3 `R2`) and propagating automatically to `flow_fused_report_service.py:50` (shared by object identity).
  - `S19TuiApp.BINDINGS`, `SCREEN_CONTAINER_IDS`, `_FOCUS_TARGETS`, `TC-B100-09` (`0` new `S19TuiApp` `self.*` attrs), and `SCREENS_MODULES_AT_BASE` remain untouched.
  - Registered legacy test reconciliations (preserve pure CRLF on `#1–#4` and pure LF on `#5–#6`; docstring parity per E3 `R5`):
    1. `tests/test_legend_n8.py` (line 216 — pure CRLF): `for glyph in ("✗", "!", "✓", "·"):`.
    2. `tests/test_b101_inplace_views.py` (lines 88, 89, 1377, 1406, 1498, 1535, 1572 — pure CRLF): `"⚠ 1 B..."` / `"⚠ 2 B..."` / `"⚠ GUARD"` → `"! 1 B..."` / `"! 2 B..."` / `"! GUARD"`.
    3. `tests/test_b101_split_join_band.py` (lines 433, 458, 463, 465, 484, 487, 546, 558, 584, 592 — pure CRLF): `"⚠ ..."` / `"⚠ GUARD  ..."` → `"! ..."` / `"! GUARD  ..."`.
    4. `tests/test_b101_inc13_perf.py` (lines 267, 290 — pure CRLF): `"⚠ ..."` → `"! ..."` (`state_line = f"! {fmtB(conflicts)} would clobber source — abort on export"`).
    5. `tests/test_tui_directionb.py` (line 508 — pure LF): `("checks", "▪", "C"),`.
    6. `tests/test_id_registry.py` (line 293 — pure LF): bump measured `EXPECTED_SCANNED_TEST_FILES` `418 -> 419` for `tests/test_u2_inc6_static_gates_zero.py`.
  - **Advisory SVG Snapshot Drift Note (E3 `R5`):** Updating `rail.py:89` (`☑` → `▪`) affects **`19 of 29`** committed baselines under `tests/__snapshots__/test_tui_snapshot/` (`120x30` and `160x40` renders; the `10` `80x24` baselines clip below `Flow`; `4` baselines also reflect Inc 5 `⚠` → `!`; all non-blocking `continue-on-error: true` in CI and skipped locally). Per `snapshot-regen.yml` policy, do not regenerate SVGs locally; trigger one canonical-CI `snapshot-regen.yml` run after Batch B merges to refresh all Inc 5 + Inc 6 glyph updates together.

## EARS Requirements

### R-U2.29 — Replace all 6 2-cell `⚠` glyphs with 1-cell `!` in `s19_app/tui/legend.py`
- **Story:** `US-U2-4`
- **Pass threshold:** `3/3`
- **Negative control (`M29`):** Restore `⚠` (`U+26A0`) on any of the 6 lines (`589, 717, 752, 757, 762, 796` — AST line `795` per E3 `R4`) in `s19_app/tui/legend.py` so `legend.py` drifts from Inc 5's live `"!"` glyphs and fails `TUI-GLYPH-01`.
- **Statement:** While `s19_app/tui/legend.py` builds the Legend cards for `workspace` (`_workspace_lines`), `mac` (`_mac_lines`), and `issues` (`_issues_lines`), the system shall replace all six `⚠` (`U+26A0`) occurrences (physical lines `589, 717, 752, 757, 762, 796`, with line `796` inside the multiline string starting at AST line `795`, E3 `R4`) with 1-cell `"!"` so Legend examples match Inc 5's live Workspace (`!4 OOO`), MAC (`! out-of-image`, `! VVT_TEMP`), and Issues (`!/• head W/I groups`) screens, leaving `0` `U+26A0` occurrences in `s19_app/tui/legend.py` and `0E/0W` on `tui_lint.py --strict`.

### R-U2.30 — Replace 2-cell `☑` with 1-cell `▪` on Checks in `s19_app/tui/rail.py`
- **Story:** `US-U2-4`
- **Pass threshold:** `3/3`
- **Negative control (`M30`):** Restore `RailEntry("checks", "☑", "C", "Checks")` at `s19_app/tui/rail.py:89` so `TUI-GLYPH-01` fires and `rail.py` disagrees with `top_menu.py:126`.
- **Statement:** While `s19_app/tui/rail.py` defines `RAIL_ENTRIES` for the Direction B activity rail (consumed by `RAIL_ENTRIES_B94` and `RailItem`), the system shall set the `"checks"` entry glyph to 1-cell `"▪"` (`U+25AA`) at line 89 (updating its line 79 comment to `Checks=(U+25AA,C)`), matching `top_menu.py:126`, keeping all 12 `RAIL_ENTRIES_B94` Unicode glyphs pairwise distinct, preserving `ascii_glyph == "C"` and `label == "Checks"`, and leaving `0` `U+2611` occurrences in `s19_app/tui/rail.py` and `0E/0W` on `tui_lint.py --strict`.

### R-U2.31 — Replace all 3 2-cell `⚠` glyphs with 1-cell `!` in `SplitJoinWindow._state_text()` (`s19_app/tui/segment_split_view.py`)
- **Story:** `US-U2-4`
- **Pass threshold:** `3/3`
- **Negative control (`M31a` / `M31b` / `M31c`):** Restore `⚠` (`U+26A0`) in the conflict branch (`:1849`, `M31a`), the span guard branch (`:1854`, `M31b`), or the empty-file branch (`:1862`, `M31c`) of `SplitJoinWindow._state_text()` so `TUI-GLYPH-01` fires.
- **Statement:** When `SplitJoinWindow._state_text(plan)` renders the conflict-abort (`plan.conflicts`), span-guard (`plan.guard`), or empty-file (`plan.empty_files`) state line in `s19_app/tui/segment_split_view.py` (lines `1849, 1854, 1862`, plus module docstring line `30`), the system shall prefix each warning line with 1-cell `"! "` (`"! <size> would clobber source — abort on export"`, `"! GUARD  <span_str> span"`, `"! <n> empty file(s) — 0 B of source"`), preserving `S_WARN_B`/`S_DIM` styles, conflict > guard > empty priority, confirm flags `(False, True, True)`, `0` `U+26A0` occurrences in `s19_app/tui/segment_split_view.py`, and `0E/0W` on `tui_lint.py --strict`.

### R-U2.32 — Replace 2-cell `✖` with 1-cell `✗` in `_STATUS_GLYPH[BLOCK_STATUS_ERROR]` (`s19_app/tui/services/flow_report_service.py`)
- **Story:** `US-U2-4`
- **Pass threshold:** `3/3`
- **Negative control (`M32`):** Restore `BLOCK_STATUS_ERROR: "✖"` (`U+2716`) at `s19_app/tui/services/flow_report_service.py:145` so `TUI-GLYPH-01` fires and report error glyphs diverge from `flow_screens.py:402-405`.
- **Statement:** While `s19_app/tui/services/flow_report_service.py` defines `_STATUS_GLYPH` for Flow Markdown/HTML/fused report ledgers (shared by object identity with `flow_fused_report_service.py:50`), the system shall map `BLOCK_STATUS_ERROR` to 1-cell `"✗"` (`U+2717`) at line 145 (matching `flow_screens.py:402-405`, E3 `R2`), keeping all five `BLOCK_STATUS_*` keys intact, leaving `0` `U+2716` occurrences in `s19_app/tui/services/flow_report_service.py`, and passing `tui_lint.py --strict` with `0E/0W`.

### R-U2.33 — Repo-wide `tui_lint.py --strict s19_app/tui` **`0 errors, 0 warnings`**, pure EOLs & `4/4` budget
- **Story:** `US-U2-4`
- **Pass threshold:** `3/3`
- **Negative control (`M33a` / `M33b`):** (`M33a`) Reintroduce any `tui_lint` error or warning anywhere in `s19_app/tui` so `tui_lint.py --strict s19_app/tui` exits non-zero or `--json` returns non-empty findings; (`M33b`) corrupt CRLF on `legend.py`/`rail.py`/`segment_split_view.py` or LF on `flow_report_service.py`.
- **Statement:** The system shall unconditionally preserve pure CRLF on `legend.py`, `rail.py`, and `segment_split_view.py`, pure LF (`b"\n" in raw and b"\r" not in raw`, E3 `R4`) on `flow_report_service.py`, constrain Inc 6 source changes to `4/4` files with `0` new `S19TuiApp` `self.*` attributes, keep `tests/test_id_registry.py` (`EXPECTED_SCANNED_TEST_FILES = 419`) passing, and pass `tui_lint.py --strict s19_app/tui` with **`0` errors and `0` warnings** (`json.loads(stdout) == {"errors": 0, "warnings": 0, "findings": []}`, E3 `R4`) across the entire `s19_app/tui` package when `tui_lint.py` is installed.
