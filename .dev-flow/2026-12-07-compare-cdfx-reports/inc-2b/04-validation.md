# INC 2b — 04 Validation Record (E5)

**Verdict: PASS.** Zero-extra-row Compare Hub (`Images | A2L | MAC`) and M3 Synced Side-by-Side MAC Compare panel verified GREEN (`3/3` Pilot integration/C-17/multi-width tests + `203 passed` diff/law suite), `7/7` negative-control mutants KILLED, `tui_lint --strict` `0/0`, `tui_audit --strict` `0/0` at `80x24` & `120x34`, SVG captures saved, and all E5 BLOCKER/MAJOR findings (`F-E5-01`, `F-E5-05`, `F-E5-06`) fixed and proven.

## Evidence (generated & committed)

- Code-Wire lint (`not read=0 nodes=7 entities=0 edges=6`): `evidence/codewire-lint.txt`
- Strict TUI linter (`0 error(s), 0 warning(s)`): `evidence/tui-lint.txt`
- Strict runtime audit (`0 error(s), 0 warning(s)` at `80x24` & `120x34`): `evidence/tui-audit.txt`
- GREEN Pilot run (`3 passed`, post-E5 fixes): `evidence/green-inc2b.txt`
- Negative-control mutant battery (`7/7 KILLED, 0 SURVIVED`, including `F-E5-01` raw border-title mutant): `evidence/mutant-run.txt`
- Real rendered SVG captures (`80x24` & `120x34`): `evidence/mac-compare-80x24.svg`, `evidence/mac-compare-120x34.svg`

## Independent E5 Review & Fixes

Reviewed by independent E5 code & security reviewer (`c5209c3c-f4ee-4025-823a-83f200d3f6cb`, `E5-review.md`):
- `F-E5-01` (BLOCKER): Replaced plain-string `pane_a.border_title` / `pane_b.border_title` with `rich.text.Text(...)`, eliminating `@click=app.quit` / Rich markup injection; added permanent regression assertion + mutant (`R-MAC-CMP.14-raw-border-title-markup`, KILLED).
- `F-E5-05` (MAJOR): Replaced synchronous `_syncing_cursor` toggle with per-table `_pending_sync_rows` queue so rapid back-to-back moves (`move(1) -> move(4)`) never bounce backward.
- `F-E5-06` (MAJOR): Removed vacuous `or` in C-17 assertion, verified rendered visual plain + `_border_title` spans, bidirectional + rapid lockstep sync, and panel retention after refusal.
- `F-E5-09` (MINOR): Logged to backlog.

## Not Run

- Full 385-file repository suite and `REQUIREMENTS.md` canon fold (batch-end obligations).

## Trace

`trace_check.py --req .dev-flow/2026-12-07-compare-cdfx-reports/inc-2b/01-requirements.md --base b5ebdb0db --src s19_app`: `US`, `CASE`, `TEST`, `SLICE`, `EVID` — **0 gap(s)** (verified after commit).
