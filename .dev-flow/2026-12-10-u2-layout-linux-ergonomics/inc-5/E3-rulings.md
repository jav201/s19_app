# Inc 5 E3 Design Review Rulings — `ab_diff` `.set_class()` & 1-Cell Warning Glyphs (`UX-17` part 2)

- **Reviewer:** Independent `research` subagent (`a463c90c-4632-4d29-b97b-e4a58e142320`)
- **Verdict:** **`GO WITH RULINGS`** (`R1`–`R5`, all folded into `01-requirements.md`, `02-test-cases.md`, and `graph.md` before E4)

| Ruling | Disposition | Folded Into |
|---|---|---|
| **R1** — Avoid CI silent skip of CRLF/registry/reconciled-gate assertions if `tui_lint.py` is absent; also assert `[f for f in findings if f.get("severity") == "warn"] == []` and `set(counts) <= {"TUI-GLYPH-01"}` | **Adopted** | `01-requirements.md` (`R-U2.28`), `02-test-cases.md` (`R-U2.28/1`) |
| **R2** — Record 4 unregistered advisory SVG snapshot drifts in `tests/__snapshots__/test_tui_snapshot/` (`issues-comfortable`, `issues-compact`, `workspace-comfortable`, `workspace-compact`); defer canonical-CI `snapshot-regen.yml` until post-Inc-6 | **Adopted** | `01-requirements.md` (Advisory Snapshot Drift Note) |
| **R3** — Adopt `status.update(safe_text(message).plain)` at `ab_diff.py:807` (`safe_text` already imported at `:15`, parity with `a2l_compare.py:519` & `mac_compare.py:481`) + assert rendered text, C0/C1 scrub, exact `sev-*` class set, `-textual-compact`, and 1-arg default `"sev-info"` in `R-U2.24/1` | **Adopted** | `01-requirements.md` (`R-U2.24`), `02-test-cases.md` (`R-U2.24/1`), `graph.md` |
| **R4** — Tighten `R-U2.25/1` (`_mac_status_glyph("OK", "no")` + rendered MAC cell span `"orange3"`), `R-U2.26/1` (exact span slice equality `YELLOW` / `VALUE`), and `R-U2.27/1` (full closed `_SEVERITY_GLYPH` dict equality) | **Adopted** | `02-test-cases.md` (`R-U2.25/1`, `R-U2.26/1`, `R-U2.27/1`) |
| **R5** — Complete legacy test doc/comment lines (`test_tui_mac_coverage.py:9`, `test_tui_workspace_insight.py:252,285` `⚠0 OOO -> !0 OOO`) and EOL matrix (CRLF on 4 source files + legacy `#1–#6`; LF on legacy `#7–#8`) | **Adopted** | `01-requirements.md` (Legacy Test Updates) |
