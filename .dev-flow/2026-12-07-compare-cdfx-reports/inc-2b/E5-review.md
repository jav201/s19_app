# E5 Independent Code & Security Review & Rulings — Inc 1, Inc 2a, Inc 2b

Reviewer: `c5209c3c-f4ee-4025-823a-83f200d3f6cb`. Initial verdict: **CHANGES REQUIRED (1 BLOCKER, 5 MAJOR, 3 MINOR)**. All 6 BLOCKER/MAJOR findings + `F-E5-07` were fixed in-increment with regression tests and re-verified GREEN + mutants KILLED; remaining 2 MINOR items logged to backlog.

| Id | Severity | Kind | Summary | Ruling & Resolution |
|---|---|---|---|---|
| F-E5-01 | BLOCKER | impl | Plain-str `border_title` in `MacComparePanel` allowed `@click=app.quit` & Rich markup injection from hostile `.mac` filenames | **FIXED:** Wrapped `pane_a.border_title` & `pane_b.border_title` in `rich.text.Text(...)`; added Pilot regression test asserting literal brackets and zero `@click` spans + mutant `R-MAC-CMP.14-raw-border-title-markup` (KILLED). |
| F-E5-02 | MAJOR | impl | Embedded `\x00` or directory path raised unhandled `ValueError` in `compare_mac_files` and `_resolve_report_destination` | **FIXED:** Explicit NUL check + `stat.S_ISREG` + `(ValueError, OSError, RuntimeError)` guards returning refused results; regression tests added in `test_mac_compare_service.py`. |
| F-E5-03 | MAJOR | impl | HTML `_esc` omitted `markdown_safety._normalise` (BiDi RLO/ZWSP/surrogates) | **FIXED:** Routed `_esc` through `_normalise` before `html.escape(..., quote=True)`; regression test asserts zero raw `\u202e`/`\u200b` in HTML. |
| F-E5-04 | MAJOR | impl | A2L address-mismatch note only ran in `MOVED` branch | **FIXED:** Computed A2L mismatch note across all row statuses (`UNCHANGED`, `ADDED`, `ALIAS_CHANGED`, `MOVED`); regression assertions added. |
| F-E5-05 | MAJOR | impl | Async `RowHighlighted` bounce race on back-to-back moves in `MacComparePanel` | **FIXED:** Replaced boolean toggle with per-table `_pending_sync_rows` queue; Pilot test verifies `move(1) -> pause(0) -> move(4)` lands on `(4, 4)` + `B -> A` sync. |
| F-E5-06 | MAJOR | impl | Vacuous `or` and incomplete assertions in `test_tui_mac_compare.py` | **FIXED:** Asserted rendered visual plain without `or`, `_border_title` spans, post-refusal row retention + `has_comparison()`, rapid + bidirectional sync. |
| F-E5-07 | MINOR | design-gap | `interfaces.md` §1/§2 drifted from implemented signatures | **FIXED:** Reconciled `interfaces.md` §1 and §2. |
| F-E5-08 | MINOR | design-gap | Linux cascade shared deadline & Windows wording in NUL notice | **BACKLOG:** Documented for future polish; no correctness/security defect on Linux or Windows. |
| F-E5-09 | MINOR | impl | Synchronous UI-thread MAC compare/report & narrow hero 1-row trim | **BACKLOG:** Acceptable for typical `.mac` sizes; candidate for future worker wrap if huge `.mac` files arise. |
